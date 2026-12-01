//! Physical placement hints are not authority. This first profile only handles
//! raw original bytes; encoded/encrypted placements require a future codec.
use crate::cas::{ChunkRef, MAX_CHUNK_BYTES};
use crate::{ObjectKey, ObjectStorage, StorageError};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const BLOCK: u64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Location {
    Loose,
    Pack {
        sha256: String,
        size: u64,
        offset: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPlacement {
    pub schema: String,
    pub store: String,
    pub chunk: ChunkRef,
    pub location: Location,
}

impl RawPlacement {
    /// Resolve within a caller-authorized backend/domain, never a URL or
    /// arbitrary key provided by a placement record.
    fn resolve(&self, domain: &str, store: &str) -> Result<(ObjectKey, u64, u64)> {
        ensure!(
            self.schema == "rbq.raw-placement.v1",
            "unknown placement schema"
        );
        // Validate the opaque store ID using the same fixed-width grammar.
        ChunkRef::new(&self.store, self.chunk.sha256(), 1)?;
        ensure!(
            self.store == store && self.chunk.domain() == domain,
            "placement outside selected store/domain"
        );
        match &self.location {
            Location::Loose => Ok((self.chunk.key()?, 0, self.chunk.size())),
            Location::Pack {
                sha256,
                size,
                offset,
            } => {
                ChunkRef::new(domain, sha256, 1)?;
                ensure!(
                    *size > 0 && *size <= 1024 * MAX_CHUNK_BYTES,
                    "invalid pack size"
                );
                let end = offset.checked_add(self.chunk.size());
                ensure!(
                    end.is_some_and(|end| end <= *size),
                    "pack slice out of bounds"
                );
                let key = ObjectKey::parse(&format!(
                    "cas/v1/domains/{domain}/packs/sha256/{}/{sha256}",
                    &sha256[..2]
                ))?;
                Ok((key, *offset, *size))
            }
        }
    }

    /// Verify the selected slice's exact original bytes before returning.
    /// This does not claim that the rest of the pack was verified.
    pub fn read_verified(
        &self,
        storage: &dyn ObjectStorage,
        domain: &str,
        store: &str,
    ) -> Result<Vec<u8>> {
        let (key, offset, object_size) = self.resolve(domain, store)?;
        ensure!(storage.capabilities().range_reads, "range reads required");
        ensure!(
            storage.head(&key)?.size == object_size,
            "object size mismatch"
        );
        let mut output = Vec::with_capacity(self.chunk.size() as usize);
        let mut hash = Sha256::new();
        let end = offset + self.chunk.size();
        let mut start = offset;
        while start < end {
            let stop = (start + BLOCK).min(end);
            let block = storage.get_range(&key, start..stop)?;
            ensure!(block.len() as u64 == stop - start, "invalid range length");
            hash.update(&block);
            output.extend_from_slice(&block);
            start = stop;
        }
        if format!("{:x}", hash.finalize()) != self.chunk.sha256() {
            return Err(StorageError::Corrupt("placement content mismatch".into()).into());
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DOMAIN: &str = "0123456789abcdef0123456789abcdef";
    const STORE: &str = "1234567890abcdef1234567890abcdef";

    fn placement() -> RawPlacement {
        RawPlacement {
            schema: "rbq.raw-placement.v1".into(),
            store: STORE.into(),
            chunk: ChunkRef::new(DOMAIN, &format!("{:x}", Sha256::digest(b"hello")), 5).unwrap(),
            location: Location::Pack {
                sha256: format!("{:x}", Sha256::digest(b"xxhelloyy")),
                size: 9,
                offset: 2,
            },
        }
    }

    #[test]
    fn rejects_wrong_scope_and_overflow() {
        let mut p = placement();
        assert!(p.resolve(DOMAIN, DOMAIN).is_err());
        assert!(p.resolve(STORE, STORE).is_err());
        if let Location::Pack { offset, .. } = &mut p.location {
            *offset = u64::MAX;
        }
        assert!(p.resolve(DOMAIN, STORE).is_err());
    }

    #[cfg(feature = "storage-object-store")]
    #[test]
    fn raw_pack_slice_and_loose_object_share_identity() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let storage = crate::FsObjectStorage::open(tmp.path())?;
        let mut p = placement();
        let (key, _, _) = p.resolve(DOMAIN, STORE)?;
        storage.put(&key, b"xxhelloyy")?;
        assert_eq!(p.read_verified(&storage, DOMAIN, STORE)?, b"hello");
        storage.put(&key, b"xxworldyy")?;
        assert!(p.read_verified(&storage, DOMAIN, STORE).is_err());
        let published = crate::cas::Cas::new(&storage, DOMAIN)?.put(b"hello")?;
        assert_eq!(published.reference, p.chunk);
        p.location = Location::Loose;
        assert_eq!(p.read_verified(&storage, DOMAIN, STORE)?, b"hello");
        Ok(())
    }
}
