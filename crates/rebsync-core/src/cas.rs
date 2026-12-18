//! Domain-scoped immutable byte chunks. No format, layer or network policy.
//!
//! The domain is selected by a trusted caller, not by an incoming manifest.
//! An identifier is not an ACL or encryption boundary. Never expose this API
//! directly to an untrusted caller without separate authorization.

use crate::storage::{ObjectKey, ObjectStorage, PutOutcome, StorageError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
const READ_BLOCK_BYTES: u64 = 1024 * 1024;
type Result<T> = std::result::Result<T, StorageError>;

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_domain(domain: &str) -> Result<()> {
    if !lowercase_hex(domain, 32) {
        return Err(StorageError::InvalidKey(
            "domain must be 32 lowercase hexadecimal characters".into(),
        ));
    }
    Ok(())
}

/// A reference to the original bytes, not a ciphertext or backend ETag.
/// Deserialize only validated references; authorization is still separate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawChunkRef")]
pub struct ChunkRef {
    domain: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChunkRef {
    domain: String,
    sha256: String,
    size: u64,
}

impl TryFrom<RawChunkRef> for ChunkRef {
    type Error = StorageError;

    fn try_from(raw: RawChunkRef) -> Result<Self> {
        Self::new(&raw.domain, &raw.sha256, raw.size)
    }
}

impl ChunkRef {
    pub fn new(domain: &str, sha256: &str, size: u64) -> Result<Self> {
        validate_domain(domain)?;
        if !lowercase_hex(sha256, 64) || !(1..=MAX_CHUNK_BYTES).contains(&size) {
            return Err(StorageError::InvalidKey(
                "invalid SHA-256 or chunk size".into(),
            ));
        }
        Ok(Self {
            domain: domain.into(),
            sha256: sha256.into(),
            size,
        })
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn key(&self) -> Result<ObjectKey> {
        ObjectKey::parse(&format!(
            "cas/v1/domains/{}/chunks/sha256/{}/{}",
            self.domain,
            &self.sha256[..2],
            self.sha256
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkPut {
    pub reference: ChunkRef,
    /// False when existing identical bytes were verified and reused.
    pub created: bool,
}

/// A selected original-byte chunk source. Implementations may resolve loose
/// objects, verified pack slices or another trusted storage representation.
/// The blob reconstruction layer independently checks lengths and digests.
pub trait ChunkSource {
    fn domain(&self) -> &str;
    fn read_chunk(&self, reference: &ChunkRef) -> Result<Vec<u8>>;
}

/// A capability-scoped view of a trusted backend. The backend must enforce
/// immutable objects against all other writers. This view cannot prevent raw
/// ObjectStorage users from deleting or replacing objects.
pub struct Cas<'a> {
    storage: &'a dyn ObjectStorage,
    domain: String,
}

impl<'a> Cas<'a> {
    pub fn new(storage: &'a dyn ObjectStorage, domain: &str) -> Result<Self> {
        validate_domain(domain)?;
        Ok(Self {
            storage,
            domain: domain.into(),
        })
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    fn key(&self, reference: &ChunkRef) -> Result<ObjectKey> {
        if reference.domain() != self.domain {
            return Err(StorageError::PermissionDenied(
                "reference outside selected CAS domain".into(),
            ));
        }
        reference.key()
    }

    /// Check the bytes, not just metadata. Only internal consumers receive
    /// blocks before the whole digest is known; public reads return on success.
    fn check(&self, reference: &ChunkRef, mut block: impl FnMut(&[u8])) -> Result<()> {
        let key = self.key(reference)?;
        if !self.storage.capabilities().range_reads {
            return Err(StorageError::Unsupported(
                "CAS requires bounded range reads".into(),
            ));
        }
        if self.storage.head(&key)?.size != reference.size() {
            return Err(StorageError::Corrupt(format!("{key}: size mismatch")));
        }
        let mut hash = Sha256::new();
        let mut offset = 0;
        while offset < reference.size() {
            let end = (offset + READ_BLOCK_BYTES).min(reference.size());
            let bytes = self.storage.get_range(&key, offset..end)?;
            if bytes.len() as u64 != end - offset {
                return Err(StorageError::Corrupt(format!("{key}: short or long read")));
            }
            hash.update(&bytes);
            block(&bytes);
            offset = end;
        }
        if format!("{:x}", hash.finalize()) != reference.sha256() {
            return Err(StorageError::Corrupt(format!("{key}: SHA-256 mismatch")));
        }
        Ok(())
    }

    /// Verify with bounded memory. This says nothing about remote copies,
    /// signatures, policy acceptance, or future durability.
    pub fn verify(&self, reference: &ChunkRef) -> Result<()> {
        self.check(reference, |_| {})
    }

    /// Return original bytes only after verifying the complete chunk.
    /// Memory is bounded by the maximum chunk size plus a read block.
    pub fn read_verified(&self, reference: &ChunkRef) -> Result<Vec<u8>> {
        self.key(reference)?;
        let mut output = Vec::with_capacity(reference.size() as usize);
        self.check(reference, |block| output.extend_from_slice(block))?;
        Ok(output)
    }

    /// Publish once, then verify the winning bytes, including concurrent
    /// creations. No overwrite, repair or delete operation is exposed here.
    pub fn put(&self, data: &[u8]) -> Result<ChunkPut> {
        let caps = self.storage.capabilities();
        if !caps.atomic_create_if_absent || !caps.range_reads {
            return Err(StorageError::Unsupported(
                "CAS writes require atomic create-if-absent and bounded range reads".into(),
            ));
        }
        let size = data.len() as u64;
        if !(1..=MAX_CHUNK_BYTES).contains(&size) {
            return Err(StorageError::InvalidKey("invalid chunk size".into()));
        }
        let digest = format!("{:x}", Sha256::digest(data));
        let reference = ChunkRef::new(&self.domain, &digest, size)?;
        let key = self.key(&reference)?;
        let created = match self.storage.head(&key) {
            Ok(_) => false,
            Err(StorageError::NotFound(_)) => {
                matches!(
                    self.storage.put_if_absent(&key, data)?,
                    PutOutcome::Created(_)
                )
            }
            Err(error) => return Err(error),
        };
        self.verify(&reference)?;
        Ok(ChunkPut { reference, created })
    }
}

impl ChunkSource for Cas<'_> {
    fn domain(&self) -> &str {
        self.domain()
    }

    fn read_chunk(&self, reference: &ChunkRef) -> Result<Vec<u8>> {
        self.read_verified(reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = "0123456789abcdef0123456789abcdef";
    const DIGEST: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    #[test]
    fn stable_wire_reference_and_key() {
        let reference = ChunkRef::new(DOMAIN, DIGEST, 5).unwrap();
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../contracts/cas-chunk.v1.vectors.json"))
                .unwrap();
        assert_eq!(
            serde_json::to_value(&reference).unwrap(),
            vector["reference"]
        );
        assert_eq!(
            reference.key().unwrap().as_str(),
            vector["key"].as_str().unwrap()
        );
        assert_eq!(
            serde_json::from_value::<ChunkRef>(vector["reference"].clone()).unwrap(),
            reference
        );
        assert_eq!(format!("{:x}", Sha256::digest(b"hello")), DIGEST);
    }

    #[test]
    fn invalid_wire_references_are_refused() {
        assert!(ChunkRef::new("../private", DIGEST, 5).is_err());
        assert!(ChunkRef::new(DOMAIN, &DIGEST.to_uppercase(), 5).is_err());
        assert!(ChunkRef::new(DOMAIN, DIGEST, 0).is_err());
        assert!(ChunkRef::new(DOMAIN, DIGEST, MAX_CHUNK_BYTES + 1).is_err());
        let mut raw = serde_json::to_value(ChunkRef::new(DOMAIN, DIGEST, 5).unwrap()).unwrap();
        raw["extra"] = true.into();
        assert!(serde_json::from_value::<ChunkRef>(raw).is_err());
    }

    /// Simulates an absent HEAD followed by a competing writer winning the
    /// atomic create. The CAS must verify the winner, not its own input.
    struct RaceStore {
        winning: std::sync::Mutex<Option<Vec<u8>>>,
        corrupt: bool,
    }

    impl ObjectStorage for RaceStore {
        fn capabilities(&self) -> crate::StorageCapabilities {
            crate::StorageCapabilities {
                atomic_create_if_absent: true,
                owner_only_permissions: false,
                durable_publication: false,
                range_reads: true,
                raw_prefix_listing: false,
                max_key_bytes: 1024,
                transactions: false,
                maximum_object_bytes: None,
                encrypted_at_rest: false,
                independent_recovery: false,
                resumable: false,
            }
        }

        fn put(&self, _: &ObjectKey, _: &[u8]) -> Result<crate::ObjectMeta> {
            panic!("CAS must not overwrite")
        }

        fn put_if_absent(&self, key: &ObjectKey, data: &[u8]) -> Result<PutOutcome> {
            let mut winner = self.winning.lock().unwrap();
            let bytes = if self.corrupt {
                vec![0; data.len()]
            } else {
                data.to_vec()
            };
            *winner = Some(bytes);
            Ok(PutOutcome::AlreadyExists(crate::ObjectMeta {
                key: key.to_string(),
                size: data.len() as u64,
                last_modified: None,
                etag: None,
            }))
        }

        fn get(&self, _: &ObjectKey) -> Result<Vec<u8>> {
            panic!("CAS must use bounded ranges")
        }

        fn get_range(&self, _: &ObjectKey, range: std::ops::Range<u64>) -> Result<Vec<u8>> {
            assert!(range.end - range.start <= READ_BLOCK_BYTES);
            let winner = self.winning.lock().unwrap();
            let bytes = winner.as_ref().unwrap();
            Ok(bytes[range.start as usize..range.end as usize].to_vec())
        }

        fn head(&self, key: &ObjectKey) -> Result<crate::ObjectMeta> {
            let winner = self.winning.lock().unwrap();
            let bytes = winner
                .as_ref()
                .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
            Ok(crate::ObjectMeta {
                key: key.to_string(),
                size: bytes.len() as u64,
                last_modified: None,
                etag: None,
            })
        }

        fn list_prefix(&self, _: &str, _: usize) -> Result<Vec<crate::ObjectMeta>> {
            panic!("CAS must not enumerate")
        }

        fn delete(&self, _: &ObjectKey) -> Result<()> {
            panic!("CAS must not delete")
        }
    }

    #[test]
    fn concurrent_winner_is_verified_using_bounded_ranges() -> Result<()> {
        let data = vec![42; READ_BLOCK_BYTES as usize + 17];
        for corrupt in [false, true] {
            let storage = RaceStore {
                winning: std::sync::Mutex::new(None),
                corrupt,
            };
            let cas = Cas::new(&storage, DOMAIN)?;
            let result = cas.put(&data);
            if corrupt {
                assert!(matches!(result, Err(StorageError::Corrupt(_))));
            } else {
                let published = result?;
                assert!(!published.created);
                assert_eq!(cas.read_verified(&published.reference)?, data);
            }
        }
        Ok(())
    }

    #[test]
    fn reuse_is_domain_scoped_and_corrupt_bytes_are_never_reused() -> Result<()> {
        let storage = crate::storage::MemoryObjectStorage::new();
        let first = Cas::new(&storage, DOMAIN)?;
        let second = Cas::new(&storage, "ffffffffffffffffffffffffffffffff")?;
        let written = first.put(b"hello")?;
        assert!(written.created);
        let reused = first.put(b"hello")?;
        assert!(!reused.created);
        assert_eq!(written.reference, reused.reference);
        assert_eq!(first.read_verified(&written.reference)?, b"hello");
        assert!(matches!(
            second.verify(&written.reference),
            Err(StorageError::PermissionDenied(_))
        ));
        let other = second.put(b"hello")?;
        assert!(other.created);
        assert_ne!(written.reference.key()?, other.reference.key()?);
        assert_eq!(storage.list_prefix("cas/v1/", 0)?.len(), 2);

        // A raw backend writer violates the CAS contract. Detect corruption
        // without silently replacing it or returning unverified bytes.
        storage.put(&written.reference.key()?, b"world")?;
        assert!(matches!(first.put(b"hello"), Err(StorageError::Corrupt(_))));
        assert!(matches!(
            first.read_verified(&written.reference),
            Err(StorageError::Corrupt(_))
        ));
        assert_eq!(storage.get(&written.reference.key()?)?, b"world");
        second.verify(&other.reference)?;
        Ok(())
    }

    #[test]
    fn weak_backend_cannot_publish_shared_chunks() -> Result<()> {
        let storage = crate::storage::MemoryObjectStorage::new().without_atomic_create();
        let cas = Cas::new(&storage, DOMAIN)?;
        assert!(matches!(
            cas.put(b"hello"),
            Err(StorageError::Unsupported(_))
        ));
        assert!(storage.list_prefix("", 0)?.is_empty());
        Ok(())
    }
}
