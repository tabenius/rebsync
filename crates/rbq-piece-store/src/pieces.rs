use crate::{
    Error, LocalRepository, Repository, Result, digest, no_secret, repository::CasStorage,
    representation::canonical_json,
};
use rebsync_core::{
    cas::{Cas, ChunkRef, MAX_CHUNK_BYTES},
    piece_store::{self, History, Kind},
    sealed_template,
};
use serde::{Deserialize, Serialize};

/// One authorized domain in a local repository. No network or credentials.
pub struct PieceStore<'a> {
    repository: &'a LocalRepository,
    domain: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InlineRef {
    pub schema: String,
    pub source: ChunkRef,
    pub target: ChunkRef,
    pub target_id: String,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Integrity {
    pub dangling: Vec<InlineRef>,
}
impl<'a> PieceStore<'a> {
    pub fn new(repository: &'a LocalRepository, domain: &str) -> Result<Self> {
        Cas::new(&CasStorage(repository), domain).map_err(|_| Error::Invalid)?;
        Ok(Self {
            repository,
            domain: domain.into(),
        })
    }
    fn logical_id(id: &str) -> Result<String> {
        no_secret(id.as_bytes())?;
        if let Some(name) = id.strip_prefix("att:") {
            if name.is_empty()
                || name.len() > 117
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(Error::Invalid);
            }
            // Existing binding vocabulary has no attachment kind. A reserved
            // change-set ID reuses the exact core binding and recipe path.
            Ok(format!("change-set:attachment-{name}"))
        } else {
            let (kind, name) = id.split_once(':').ok_or(Error::Invalid)?;
            if !matches!(kind, "piece" | "draft")
                || name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(Error::Invalid);
            }
            Ok(id.into())
        }
    }
    fn prefix(&self, id: &str) -> Result<String> {
        Self::logical_id(id)?;
        Ok(format!(
            "pieces/v1/{}/{}/",
            self.domain,
            id.replace(':', "/")
        ))
    }
    fn publish(&self, id: &str, data: &[u8], parent: Option<&ChunkRef>) -> Result<ChunkRef> {
        if self.repository.is_observe_only() {
            return Err(Error::ObserveOnly);
        }
        if data.len() as u64 > MAX_CHUNK_BYTES {
            return Err(Error::TooLarge);
        }
        if data.is_empty() {
            return Err(Error::Invalid);
        }
        no_secret(data)?; // before chunking; also catches credentials across chunk boundaries
        let logical_id = Self::logical_id(id)?;
        let storage = CasStorage(self.repository);
        let cas = Cas::new(&storage, &self.domain).map_err(|_| Error::Invalid)?;
        let pin = piece_store::publish_after(&cas, Kind::Node, &logical_id, data, parent)
            .map_err(core_error)?;
        let bytes = canonical_json(&serde_json::to_value(&pin).map_err(|_| Error::Invalid)?)?;
        self.repository.append(
            &format!("{}{}", self.prefix(id)?, pin.sha256()),
            &bytes,
            &digest(&bytes),
        )?;
        Ok(pin)
    }
    pub fn put_draft(&self, id: &str, body: &[u8], parent: Option<&ChunkRef>) -> Result<ChunkRef> {
        if !id.starts_with("piece:") && !id.starts_with("draft:") {
            return Err(Error::Invalid);
        }
        self.publish(id, body, parent)
    }
    pub fn put_attachment(
        &self,
        id: &str,
        bytes: &[u8],
        parent: Option<&ChunkRef>,
    ) -> Result<ChunkRef> {
        if !id.starts_with("att:") {
            return Err(Error::Invalid);
        }
        self.publish(id, bytes, parent)
    }
    /// Existing dedicated template validator and key; no plaintext or re-encoding.
    pub fn put_template_instance(&self, bytes: &[u8]) -> Result<sealed_template::Observation> {
        if self.repository.is_observe_only() {
            return Err(Error::ObserveOnly);
        }
        no_secret(bytes)?;
        let observed = sealed_template::observe(bytes).map_err(|_| Error::Invalid)?;
        self.repository
            .append(&observed.key, bytes, &observed.sha256)?;
        sealed_template::observe_object(&observed.key, &self.repository.read(&observed.key)?)
            .map_err(|_| Error::Corrupt)
    }
    /// Read one explicitly selected revision, never an implicitly chosen head.
    pub fn get(&self, id: &str, pin: &ChunkRef) -> Result<Vec<u8>> {
        let logical_id = Self::logical_id(id)?;
        if pin.domain() != self.domain {
            return Err(Error::Invalid);
        }
        self.repository
            .read(pin.key().map_err(|_| Error::Invalid)?.as_str())?;
        let storage = CasStorage(self.repository);
        let cas = Cas::new(&storage, &self.domain).map_err(|_| Error::Invalid)?;
        Ok(piece_store::read(&cas, pin, Kind::Node, &logical_id)
            .map_err(core_error)?
            .bytes()
            .to_vec())
    }
    pub fn history(&self, id: &str) -> Result<History> {
        let prefix = self.prefix(id)?;
        let mut pins = Vec::new();
        let mut after = None;
        loop {
            let page = self.repository.list(&prefix, after.as_deref(), 100)?;
            for o in page.objects {
                let pin: ChunkRef = serde_json::from_slice(&self.repository.read(&o.key)?)
                    .map_err(|_| Error::Corrupt)?;
                if o.key != format!("{prefix}{}", pin.sha256()) {
                    return Err(Error::Corrupt);
                }
                let binding: serde_json::Value = serde_json::from_slice(
                    &self
                        .repository
                        .read(pin.key().map_err(|_| Error::Corrupt)?.as_str())?,
                )
                .map_err(|_| Error::Corrupt)?;
                if binding["id"] != Self::logical_id(id)? {
                    return Err(Error::Corrupt);
                }
                pins.push(pin);
            }
            after = page.next_after;
            if after.is_none() {
                break;
            }
        }
        let storage = CasStorage(self.repository);
        let cas = Cas::new(&storage, &self.domain).map_err(|_| Error::Invalid)?;
        piece_store::rebuild(&cas, &pins, true, Kind::Node, &Self::logical_id(id)?)
            .map_err(|_| Error::Corrupt)
    }
    /// Immutable reference from a pinned source revision to a pinned target.
    /// Missing targets remain recorded, and check_inline_refs reports them.
    pub fn link_inline_ref(
        &self,
        source_id: &str,
        source: &ChunkRef,
        target_id: &str,
        target: &ChunkRef,
    ) -> Result<String> {
        if self.repository.is_observe_only() {
            return Err(Error::ObserveOnly);
        }
        self.get(source_id, source)?;
        Self::logical_id(target_id)?;
        if target.domain() != self.domain {
            return Err(Error::Invalid);
        }
        let link = InlineRef {
            schema: "rbq.inline-ref.v1".into(),
            source: source.clone(),
            target: target.clone(),
            target_id: target_id.into(),
        };
        let bytes = canonical_json(&serde_json::to_value(link).map_err(|_| Error::Invalid)?)?;
        let hash = digest(&bytes);
        self.repository.append(
            &format!("inline/v1/{}/{}/{hash}", self.domain, source.sha256()),
            &bytes,
            &hash,
        )?;
        Ok(hash)
    }
    pub fn check_inline_refs(&self, source: &ChunkRef) -> Result<Integrity> {
        if source.domain() != self.domain {
            return Err(Error::Invalid);
        }
        let prefix = format!("inline/v1/{}/{}/", self.domain, source.sha256());
        let mut dangling = Vec::new();
        let mut after = None;
        loop {
            let page = self.repository.list(&prefix, after.as_deref(), 100)?;
            for o in page.objects {
                let bytes = self.repository.read(&o.key)?;
                let link: InlineRef = serde_json::from_slice(&bytes).map_err(|_| Error::Corrupt)?;
                if link.schema != "rbq.inline-ref.v1"
                    || link.source != *source
                    || link.target.domain() != self.domain
                    || o.key != format!("{prefix}{}", digest(&bytes))
                {
                    return Err(Error::Corrupt);
                }
                match self.get(&link.target_id, &link.target) {
                    Ok(_) => {}
                    Err(Error::NotFound) => dangling.push(link),
                    Err(e) => return Err(e),
                }
            }
            after = page.next_after;
            if after.is_none() {
                break;
            }
        }
        Ok(Integrity { dangling })
    }
    pub fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<crate::Page> {
        self.repository.list(prefix, after, limit)
    }
}

fn core_error(error: anyhow::Error) -> Error {
    use rebsync_core::storage::StorageError;
    match error.downcast_ref::<StorageError>() {
        Some(StorageError::NotFound(_)) => Error::NotFound,
        Some(StorageError::Unavailable(_)) => Error::Unreachable,
        _ => Error::Corrupt,
    }
}
