use crate::{Error, Result, digest, no_secret};
use rebsync_core::{
    chrono::{DateTime, Utc},
    rbq_contract,
    storage::{
        self, ObjectKey, ObjectMeta, ObjectStorage, PutOutcome, StorageCapabilities, StorageError,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    ops::Range,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Object {
    pub key: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at: DateTime<Utc>,
}
#[derive(Debug, Serialize)]
pub struct Page {
    pub objects: Vec<Object>,
    pub next_after: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Append {
    pub key: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created: bool,
}
#[derive(Debug, Serialize)]
pub struct Description {
    pub schema: &'static str,
    pub repository_id: String,
    pub private: bool,
    /// A local URI, replaced by the HTTP host when serving the logical routes.
    pub endpoint: String,
    pub capabilities: Vec<&'static str>,
    pub limits: serde_json::Value,
}
/// Synchronous logical rbq-repository.v1 routes; implementations never turn
/// transport failures into empty pages or NotFound. Bytes and hashes are logical,
/// uncompressed bytes. HTTP authentication and negotiation belong to WS2/WS3.
pub trait Repository: Send + Sync {
    fn describe(&self) -> Result<Description>;
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page>;
    fn read(&self, key: &str) -> Result<Vec<u8>>;
    fn append(&self, key: &str, bytes: &[u8], content_sha256: &str) -> Result<Append>;
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    schema: String,
    encoding: String,
    representation: String,
    object: Object,
}
/// Private directory owned by the host. No credentials are accepted or retained.
/// Do not share write access to this directory with untrusted OS users.
pub struct LocalRepository {
    root: PathBuf,
    id: String,
    observe_only: bool,
    last_good: std::sync::Mutex<Option<DateTime<Utc>>>,
}
impl LocalRepository {
    pub fn open(root: impl AsRef<Path>, repository_id: &str, observe_only: bool) -> Result<Self> {
        no_secret(repository_id.as_bytes())?;
        if !rbq_contract::valid_endpoint_id(repository_id) {
            return Err(Error::Invalid);
        }
        let root = root.as_ref().join(repository_id);
        if !observe_only {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&root).map_err(|_| Error::Unreachable)?;
        }
        let meta = fs::symlink_metadata(&root).map_err(|_| Error::Unreachable)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            root,
            id: repository_id.into(),
            observe_only,
            last_good: std::sync::Mutex::new(None),
        })
    }
    fn key(key: &str) -> Result<ObjectKey> {
        no_secret(key.as_bytes())?;
        ObjectKey::parse(key).map_err(|_| Error::Invalid)
    }
    fn path(&self, key: &str) -> PathBuf {
        self.root.join(format!("{}.rbqo", digest(key.as_bytes())))
    }
    fn load(&self, key: &str) -> Result<(Header, Vec<u8>)> {
        Self::key(key)?;
        self.load_path(&self.path(key), Some(key))
    }
    fn load_path(&self, path: &Path, expected: Option<&str>) -> Result<(Header, Vec<u8>)> {
        if !fs::metadata(&self.root).is_ok_and(|m| m.is_dir()) {
            return Err(Error::Unreachable);
        }
        let meta = fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::NotFound
            } else {
                Error::Unreachable
            }
        })?;
        if !meta.is_file()
            || meta.file_type().is_symlink()
            || meta.len() > (rbq_contract::MAX_OBJECT_BYTES + 8192) as u64
        {
            return Err(Error::Corrupt);
        }
        let mut raw = Vec::new();
        fs::File::open(path)
            .map_err(|_| Error::Unreachable)?
            .take((rbq_contract::MAX_OBJECT_BYTES + 8193) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| Error::Unreachable)?;
        let split = raw.iter().position(|b| *b == b'\n').ok_or(Error::Corrupt)?;
        if split > 8192 {
            return Err(Error::Corrupt);
        }
        let h: Header = serde_json::from_slice(&raw[..split]).map_err(|_| Error::Corrupt)?;
        Self::key(&h.object.key).map_err(|_| Error::Corrupt)?;
        if h.schema != "rbq.local-object.v1"
            || h.object.size_bytes > rbq_contract::MAX_OBJECT_BYTES as u64
            || expected.is_some_and(|k| k != h.object.key)
            || self.path(&h.object.key) != path
        {
            return Err(Error::Corrupt);
        }
        let payload = &raw[split + 1..];
        let bytes = match h.encoding.as_str() {
            "identity" => payload.to_vec(),
            "zstd" => {
                let mut decoder =
                    zstd::stream::read::Decoder::new(payload).map_err(|_| Error::Corrupt)?;
                decoder.window_log_max(23).map_err(|_| Error::Corrupt)?;
                let mut out = Vec::new();
                decoder
                    .take(rbq_contract::MAX_OBJECT_BYTES as u64 + 1)
                    .read_to_end(&mut out)
                    .map_err(|_| Error::Corrupt)?;
                out
            }
            _ => return Err(Error::Corrupt),
        };
        let bytes = match h.representation.as_str() {
            "bytes" => bytes,
            "cbor" => crate::representation::canonical_json(
                &crate::representation::decode_cbor(&bytes).map_err(|_| Error::Corrupt)?,
            )
            .map_err(|_| Error::Corrupt)?,
            _ => return Err(Error::Corrupt),
        };
        if bytes.len() as u64 != h.object.size_bytes || digest(&bytes) != h.object.sha256 {
            return Err(Error::Corrupt);
        }
        no_secret(&bytes)?;
        Ok((h, bytes))
    }
    /// Optional application/cbor route adapter; digest covers canonical JSON.
    pub fn append_cbor(&self, key: &str, cbor: &[u8], content_sha256: &str) -> Result<Append> {
        let bytes =
            crate::representation::canonical_json(&crate::representation::decode_cbor(cbor)?)?;
        self.append(key, &bytes, content_sha256)
    }
    /// Refuses objects whose exact bytes are not canonical JSON.
    pub fn read_cbor(&self, key: &str) -> Result<Vec<u8>> {
        let bytes = self.read(key)?;
        let value = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if crate::representation::canonical_json(&value)? != bytes {
            return Err(Error::Invalid);
        }
        crate::representation::encode_cbor(&value)
    }
    /// Last successful local repository operation in this process; never invented
    /// for a newly opened handle. A host may persist health separately.
    pub fn last_good_at(&self) -> Option<DateTime<Utc>> {
        self.last_good.lock().ok().and_then(|v| *v)
    }
    fn healthy(&self) {
        if let Ok(mut time) = self.last_good.lock() {
            *time = Some(Utc::now());
        }
    }
    pub fn is_observe_only(&self) -> bool {
        self.observe_only
    }
}
impl Repository for LocalRepository {
    fn describe(&self) -> Result<Description> {
        fs::read_dir(&self.root).map_err(|_| Error::Unreachable)?;
        self.healthy();
        Ok(Description {
            schema: rbq_contract::SCHEMA,
            repository_id: self.id.clone(),
            private: true,
            endpoint: format!("local:{}", self.id),
            capabilities: if self.observe_only {
                vec!["describe", "list", "read"]
            } else {
                vec!["describe", "list", "read", "append"]
            },
            limits: serde_json::json!({"object_bytes":rbq_contract::MAX_OBJECT_BYTES,"key_bytes":storage::MAX_KEY_BYTES,"segment_bytes":storage::MAX_SEGMENT_BYTES,"list_limit_min":1,"list_limit_max":100,"list_limit_default":20}),
        })
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
        no_secret(prefix.as_bytes())?;
        storage::validate_prefix(prefix).map_err(|_| Error::Invalid)?;
        if !(1..=rbq_contract::LIST_LIMIT_MAX).contains(&limit) {
            return Err(Error::Invalid);
        }
        if let Some(after) = after {
            Self::key(after)?;
        }
        let mut objects = std::collections::BTreeMap::new();
        for entry in fs::read_dir(&self.root).map_err(|_| Error::Unreachable)? {
            let path = entry.map_err(|_| Error::Unreachable)?.path();
            if path.extension().is_none_or(|x| x != "rbqo") {
                continue;
            }
            let (h, _) = self.load_path(&path, None)?;
            if h.object.key.starts_with(prefix) && after.is_none_or(|a| h.object.key.as_str() > a) {
                objects.insert(h.object.key.clone(), h.object);
                if objects.len() > limit + 1 {
                    objects.pop_last();
                }
            }
        }
        let mut objects: Vec<_> = objects.into_values().collect();
        let more = objects.len() > limit;
        objects.truncate(limit);
        let next_after = if more {
            objects.last().map(|o| o.key.clone())
        } else {
            None
        };
        self.healthy();
        Ok(Page {
            objects,
            next_after,
        })
    }
    fn read(&self, key: &str) -> Result<Vec<u8>> {
        let bytes = self.load(key)?.1;
        self.healthy();
        Ok(bytes)
    }
    fn append(&self, key: &str, bytes: &[u8], content_sha256: &str) -> Result<Append> {
        if self.observe_only {
            return Err(Error::ObserveOnly);
        }
        Self::key(key)?;
        if bytes.len() > rbq_contract::MAX_OBJECT_BYTES {
            return Err(Error::TooLarge);
        }
        no_secret(bytes)?;
        if key.starts_with(rebsync_core::sealed_template::KEY_PREFIX) {
            rebsync_core::sealed_template::observe_object(key, bytes)
                .map_err(|_| Error::Invalid)?;
        }
        let sha256 = digest(bytes);
        if sha256 != content_sha256 {
            return Err(Error::Corrupt);
        }
        // Only new canonical inline records opt into CBOR; all existing byte
        // formats retain their exact representation and identity.
        let cbor = if key.starts_with("inline/v1/") {
            serde_json::from_slice(bytes).ok().and_then(|v| {
                (crate::representation::canonical_json(&v).ok()?.as_slice() == bytes)
                    .then(|| crate::representation::encode_cbor(&v).ok())
                    .flatten()
            })
        } else {
            None
        };
        let (representation, stored) = cbor.as_deref().map_or(("bytes", bytes), |c| ("cbor", c));
        // Sealed paths retain identity encoding. Independent contexts per object.
        let compressed =
            if stored.len() >= 256 && !key.starts_with(rebsync_core::sealed_template::KEY_PREFIX) {
                Some(zstd::stream::encode_all(stored, 3).map_err(|_| Error::Unreachable)?)
            } else {
                None
            };
        let (encoding, payload) = match compressed.as_deref() {
            Some(c) if c.len() * 100 <= stored.len() * 95 => ("zstd", c),
            _ => ("identity", stored),
        };
        let h = Header {
            schema: "rbq.local-object.v1".into(),
            encoding: encoding.into(),
            representation: representation.into(),
            object: Object {
                key: key.into(),
                sha256: sha256.clone(),
                size_bytes: bytes.len() as u64,
                created_at: Utc::now(),
            },
        };
        let mut stage =
            tempfile::NamedTempFile::new_in(&self.root).map_err(|_| Error::Unreachable)?;
        serde_json::to_writer(&mut stage, &h).map_err(|_| Error::Unreachable)?;
        stage
            .write_all(b"\n")
            .and_then(|_| stage.write_all(payload))
            .and_then(|_| stage.as_file().sync_all())
            .map_err(|_| Error::Unreachable)?;
        let created = match stage.persist_noclobber(self.path(key)) {
            Ok(_) => true,
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(_) => return Err(Error::Unreachable),
        };
        if self.load(key)?.1 != bytes {
            return Err(Error::Conflict);
        }
        fs::File::open(&self.root)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Unreachable)?;
        self.healthy();
        Ok(Append {
            key: key.into(),
            sha256,
            size_bytes: bytes.len() as u64,
            created,
        })
    }
}

/// Private bridge to the existing CAS; no mutation/delete escape hatch.
pub(crate) struct CasStorage<'a>(pub &'a LocalRepository);
fn storage_error(e: Error) -> StorageError {
    match e {
        Error::NotFound => StorageError::NotFound("object".into()),
        Error::Corrupt => StorageError::Corrupt("object".into()),
        Error::Unreachable => StorageError::Unavailable("local repository".into()),
        _ => StorageError::Backend(e.to_string()),
    }
}
fn meta(o: Object) -> ObjectMeta {
    ObjectMeta {
        key: o.key,
        size: o.size_bytes,
        last_modified: Some(o.created_at),
        etag: Some(o.sha256),
    }
}
impl ObjectStorage for CasStorage<'_> {
    fn capabilities(&self) -> StorageCapabilities {
        StorageCapabilities {
            atomic_create_if_absent: true,
            // Existing repository directories and ancestors are not yet verified.
            owner_only_permissions: false,
            durable_publication: false,
            range_reads: true,
            raw_prefix_listing: true,
            max_key_bytes: storage::MAX_KEY_BYTES,
            transactions: false,
            maximum_object_bytes: Some(rbq_contract::MAX_OBJECT_BYTES as u64),
            encrypted_at_rest: false,
            independent_recovery: false,
            resumable: false,
        }
    }
    fn put(&self, _: &ObjectKey, _: &[u8]) -> std::result::Result<ObjectMeta, StorageError> {
        Err(StorageError::Unsupported("append only".into()))
    }
    fn put_if_absent(
        &self,
        key: &ObjectKey,
        data: &[u8],
    ) -> std::result::Result<PutOutcome, StorageError> {
        let result = self
            .0
            .append(key.as_str(), data, &digest(data))
            .map_err(storage_error)?;
        let meta = self.head(key)?;
        Ok(if result.created {
            PutOutcome::Created(meta)
        } else {
            PutOutcome::AlreadyExists(meta)
        })
    }
    fn get(&self, key: &ObjectKey) -> std::result::Result<Vec<u8>, StorageError> {
        self.0.read(key.as_str()).map_err(storage_error)
    }
    fn get_range(
        &self,
        key: &ObjectKey,
        range: Range<u64>,
    ) -> std::result::Result<Vec<u8>, StorageError> {
        let bytes = self.get(key)?;
        if range.start >= range.end || range.end > bytes.len() as u64 {
            return Err(StorageError::Corrupt("range".into()));
        }
        Ok(bytes[range.start as usize..range.end as usize].to_vec())
    }
    fn head(&self, key: &ObjectKey) -> std::result::Result<ObjectMeta, StorageError> {
        Ok(meta(
            self.0.load(key.as_str()).map_err(storage_error)?.0.object,
        ))
    }
    fn list_prefix(
        &self,
        prefix: &str,
        limit: usize,
    ) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
        let mut out = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .0
                .list(prefix, after.as_deref(), 100)
                .map_err(storage_error)?;
            out.extend(page.objects.into_iter().map(meta));
            after = page.next_after;
            if after.is_none() || (limit != 0 && out.len() >= limit) {
                break;
            }
        }
        if limit != 0 {
            out.truncate(limit);
        }
        Ok(out)
    }
    fn delete(&self, _: &ObjectKey) -> std::result::Result<(), StorageError> {
        Err(StorageError::Unsupported("append only".into()))
    }
}
