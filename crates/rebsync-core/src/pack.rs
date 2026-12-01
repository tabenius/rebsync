//! Immutable raw packs. No compression, encryption, loose-object deletion
//! or compaction. A pack index is a reconstruction hint, not an owner root.
use crate::cas::{Cas, ChunkRef};
use crate::placement::{Location, RawPlacement};
use crate::{ObjectKey, ObjectStorage, PutOutcome, StorageError};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Write;

pub const MAX_PACK_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_PACK_CHUNKS: usize = 4096;
const MAX_INDEX_BYTES: u64 = 1024 * 1024;
const BLOCK: u64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPackIndex {
    pub schema: String,
    pub domain: String,
    pub sha256: String,
    pub size: u64,
    pub chunks: Vec<ChunkRef>,
}

impl RawPackIndex {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.schema == "rbq.raw-pack.v1", "unknown raw pack schema");
        ChunkRef::new(&self.domain, &self.sha256, 1)?;
        ensure!(
            (1..=MAX_PACK_BYTES).contains(&self.size),
            "invalid pack size"
        );
        ensure!(
            (1..=MAX_PACK_CHUNKS).contains(&self.chunks.len()),
            "invalid chunk count"
        );
        let mut size = 0;
        let mut seen = BTreeSet::new();
        for chunk in &self.chunks {
            ensure!(chunk.domain() == self.domain, "cross-domain pack");
            ensure!(seen.insert(chunk.sha256()), "duplicate chunk in pack");
            size += chunk.size();
            ensure!(size <= self.size, "pack length overflow");
        }
        ensure!(size == self.size, "pack length mismatch");
        Ok(())
    }

    pub fn id(&self) -> Result<String> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"rbq.raw-pack.v1\0");
        hash.update(self.domain.as_bytes());
        hash.update(self.sha256.as_bytes());
        hash.update(self.size.to_be_bytes());
        hash.update((self.chunks.len() as u64).to_be_bytes());
        for chunk in &self.chunks {
            hash.update(chunk.sha256().as_bytes());
            hash.update(chunk.size().to_be_bytes());
        }
        Ok(format!("{:x}", hash.finalize()))
    }

    pub fn pack_key(&self) -> Result<ObjectKey> {
        self.validate()?;
        Ok(ObjectKey::parse(&format!(
            "cas/v1/domains/{}/packs/sha256/{}/{}",
            self.domain,
            &self.sha256[..2],
            self.sha256
        ))?)
    }

    fn index_key(&self) -> Result<ObjectKey> {
        let id = self.id()?;
        Ok(ObjectKey::parse(&format!(
            "cas/v1/domains/{}/pack-index/sha256/{}/{}.json",
            self.domain,
            &id[..2],
            id
        ))?)
    }

    pub fn placements(&self, store: &str) -> Result<Vec<RawPlacement>> {
        self.validate()?;
        ChunkRef::new(store, &self.sha256, 1)?;
        let mut offset = 0;
        let mut result = Vec::new();
        for chunk in &self.chunks {
            result.push(RawPlacement {
                schema: "rbq.raw-placement.v1".into(),
                store: store.into(),
                chunk: chunk.clone(),
                location: Location::Pack {
                    sha256: self.sha256.clone(),
                    size: self.size,
                    offset,
                },
            });
            offset += chunk.size();
        }
        Ok(result)
    }

    /// Verify the entire physical pack as well as each indexed logical chunk.
    /// No evidence of retention or remote durability is implied.
    pub fn verify(&self, storage: &dyn ObjectStorage, domain: &str) -> Result<()> {
        self.validate()?;
        ensure!(self.domain == domain, "pack outside selected domain");
        ensure!(storage.capabilities().range_reads, "range reads required");
        let key = self.pack_key()?;
        ensure!(storage.head(&key)?.size == self.size, "pack size mismatch");
        let mut whole = Sha256::new();
        let mut offset = 0;
        for chunk in &self.chunks {
            let end = offset + chunk.size();
            let mut hash = Sha256::new();
            while offset < end {
                let stop = (offset + BLOCK).min(end);
                let bytes = storage.get_range(&key, offset..stop)?;
                ensure!(bytes.len() as u64 == stop - offset, "invalid pack range");
                whole.update(&bytes);
                hash.update(&bytes);
                offset = stop;
            }
            ensure!(
                format!("{:x}", hash.finalize()) == chunk.sha256(),
                "indexed chunk mismatch"
            );
        }
        ensure!(
            format!("{:x}", whole.finalize()) == self.sha256,
            "pack digest mismatch"
        );
        Ok(())
    }
}

/// Make a bounded immutable pack, verify the winning physical bytes, then
/// publish and re-read the immutable index. Caller provides a trusted staging
/// directory. A failed operation may leave an unreferenced pack; loose chunks
/// remain unchanged. No general index listing or retirement API is provided.
pub fn publish(
    storage: &dyn ObjectStorage,
    domain: &str,
    chunks: &[ChunkRef],
    staging: &std::path::Path,
) -> Result<RawPackIndex> {
    let caps = storage.capabilities();
    ensure!(
        caps.atomic_create_if_absent && caps.range_reads,
        "atomic create and ranges required"
    );
    let cas = Cas::new(storage, domain)?;
    ensure!(
        (1..=MAX_PACK_CHUNKS).contains(&chunks.len()),
        "invalid chunk count"
    );
    let size = chunks.iter().try_fold(0_u64, |sum, chunk| {
        sum.checked_add(chunk.size())
            .ok_or_else(|| anyhow::anyhow!("pack size overflow"))
    })?;
    ensure!((1..=MAX_PACK_BYTES).contains(&size), "pack size limit");
    let mut seen = BTreeSet::new();
    for chunk in chunks {
        ensure!(chunk.domain() == domain, "cross-domain pack");
        ensure!(seen.insert(chunk.sha256()), "duplicate chunk");
    }
    let mut temp = tempfile::NamedTempFile::new_in(staging)?;
    let mut whole = Sha256::new();
    for chunk in chunks {
        let data = cas.read_verified(chunk)?;
        whole.update(&data);
        temp.write_all(&data)?;
    }
    temp.as_file().sync_all()?;
    let index = RawPackIndex {
        schema: "rbq.raw-pack.v1".into(),
        domain: domain.into(),
        sha256: format!("{:x}", whole.finalize()),
        size,
        chunks: chunks.to_vec(),
    };
    let key = index.pack_key()?;
    match storage.head(&key) {
        Ok(_) => {}
        Err(StorageError::NotFound(_)) => {
            storage.put_if_absent_file(&key, temp.path())?;
        }
        Err(error) => return Err(error.into()),
    }
    index.verify(storage, domain)?;
    let key = index.index_key()?;
    let bytes = serde_json::to_vec(&index)?;
    ensure!(
        bytes.len() as u64 <= MAX_INDEX_BYTES,
        "pack index too large"
    );
    let outcome = storage.put_if_absent(&key, &bytes)?;
    let meta = match outcome {
        PutOutcome::Created(meta) | PutOutcome::AlreadyExists(meta) => meta,
    };
    ensure!(
        meta.size > 0 && meta.size <= MAX_INDEX_BYTES,
        "invalid stored index size"
    );
    let stored = storage.get_range(&key, 0..meta.size)?;
    ensure!(stored.len() as u64 == meta.size, "invalid index range");
    let stored: RawPackIndex = serde_json::from_slice(&stored)?;
    ensure!(
        stored == index && stored.id()? == index.id()?,
        "pack index mismatch"
    );
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "storage-object-store")]
    #[test]
    fn immutable_pack_roundtrip_preserves_loose_chunks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = crate::FsObjectStorage::open(dir.path().join("store"))?;
        let domain = "0123456789abcdef0123456789abcdef";
        let store_id = "1234567890abcdef1234567890abcdef";
        let cas = Cas::new(&store, domain)?;
        let first = cas.put(b"hello")?.reference;
        let second = cas.put(b"world")?.reference;
        let chunks = [first.clone(), second.clone()];
        let index = publish(&store, domain, &chunks, dir.path())?;
        assert_eq!(publish(&store, domain, &chunks, dir.path())?, index);
        index.verify(&store, domain)?;
        let placements = index.placements(store_id)?;
        assert_eq!(
            placements[0].read_verified(&store, domain, store_id)?,
            b"hello"
        );
        assert_eq!(
            placements[1].read_verified(&store, domain, store_id)?,
            b"world"
        );
        cas.verify(&first)?;
        cas.verify(&second)?;
        store.put(&index.pack_key()?, b"helloworldX")?;
        assert!(index.verify(&store, domain).is_err());
        assert!(publish(&store, domain, &chunks, dir.path()).is_err());
        assert!(publish(&store, domain, &[first.clone(), first], dir.path()).is_err());
        Ok(())
    }
}
