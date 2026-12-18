//! A narrow storage contract for Rebeqah-managed objects.
//!
//! This is the client-side interface, not an S3 or restic REST server. The
//! filesystem adapter publishes through Apache `object_store`, so publication,
//! durability and create-if-absent behavior are explicit and testable.
//!
//! Deletion exists because storage backends and administrative maintenance need
//! it, but no synchronization policy in this crate propagates deletions.

use chrono::{DateTime, Utc};
use std::fmt;
use std::ops::Range;

/// Largest key accepted by the storage boundary. S3 permits 1024 UTF-8 bytes.
pub const MAX_KEY_BYTES: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;

/// A validated, slash-separated object key.
///
/// Keys are restricted to ASCII letters, digits, `.`, `-`, `_` and `/`. This is
/// deliberately narrower than S3. It keeps filesystem mapping predictable and
/// rejects traversal, empty segments and Windows-hostile separators at the
/// boundary rather than hoping every backend agrees.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey(String);

impl ObjectKey {
    pub fn parse(value: &str) -> Result<Self, StorageError> {
        if value.is_empty() {
            return Err(StorageError::InvalidKey("key is empty".into()));
        }
        if value.len() > MAX_KEY_BYTES {
            return Err(StorageError::InvalidKey(format!(
                "key exceeds {MAX_KEY_BYTES} bytes"
            )));
        }
        if value.starts_with('/') || value.ends_with('/') {
            return Err(StorageError::InvalidKey(
                "key must not start or end with '/'".into(),
            ));
        }
        for segment in value.split('/') {
            validate_segment(segment)?;
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Validate a raw-prefix query. A prefix may end mid-segment, but never contain
/// an empty or traversal segment.
pub fn validate_prefix(prefix: &str) -> Result<(), StorageError> {
    if prefix.is_empty() {
        return Ok(());
    }
    if prefix.len() > MAX_KEY_BYTES {
        return Err(StorageError::InvalidKey(format!(
            "prefix exceeds {MAX_KEY_BYTES} bytes"
        )));
    }
    if prefix.starts_with('/') {
        return Err(StorageError::InvalidKey(
            "prefix must not start with '/'".into(),
        ));
    }
    // At most one trailing '/' ("notes/"); "notes//" has an empty segment.
    for segment in prefix.strip_suffix('/').unwrap_or(prefix).split('/') {
        validate_segment(segment)?;
    }
    Ok(())
}

fn validate_segment(segment: &str) -> Result<(), StorageError> {
    if segment.is_empty() {
        return Err(StorageError::InvalidKey("empty path segment".into()));
    }
    if segment == "." || segment == ".." {
        return Err(StorageError::InvalidKey(
            "path traversal segment is not allowed".into(),
        ));
    }
    if segment.len() > MAX_SEGMENT_BYTES {
        return Err(StorageError::InvalidKey(format!(
            "path segment exceeds {MAX_SEGMENT_BYTES} bytes"
        )));
    }
    if !segment
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(StorageError::InvalidKey(format!(
            "unsupported character in segment {segment:?}"
        )));
    }
    Ok(())
}

/// Metadata about a stored object. ETags are opaque backend validators and are
/// not content hashes; do not compare them across providers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    pub last_modified: Option<DateTime<Utc>>,
    pub etag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutOutcome {
    Created(ObjectMeta),
    AlreadyExists(ObjectMeta),
}

/// What a backend actually promises. Adapters must not claim more than they can
/// demonstrate; notably, `durable_publication` is a deployment property as much
/// as a library one.
#[derive(Clone, Copy, Debug)]
pub struct StorageCapabilities {
    /// False on filesystems without hard links (FAT/exFAT SD cards, USB
    /// sticks, Android shared storage): create-if-absent then degrades to
    /// check-then-rename, which is only safe with a single writer.
    pub atomic_create_if_absent: bool,
    /// False where the filesystem ignores or refuses Unix permissions.
    pub owner_only_permissions: bool,
    pub durable_publication: bool,
    pub range_reads: bool,
    pub raw_prefix_listing: bool,
    pub max_key_bytes: usize,
    /// Whether multi-object changes can commit or roll back together.
    pub transactions: bool,
    /// An enforced logical object ceiling; None means unspecified, not unlimited.
    pub maximum_object_bytes: Option<u64>,
    /// Cryptographic confidentiality, not merely owner-only permissions.
    pub encrypted_at_rest: bool,
    /// Independently restorable replica/backup is guaranteed by this adapter.
    pub independent_recovery: bool,
    /// This adapter provides resumable recovery of interrupted publication.
    pub resumable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    InvalidKey(String),
    NotFound(String),
    AlreadyExists(String),
    PermissionDenied(String),
    Unavailable(String),
    Corrupt(String),
    Unsupported(String),
    Backend(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(message) => write!(formatter, "invalid object key: {message}"),
            Self::NotFound(key) => write!(formatter, "object not found: {key}"),
            Self::AlreadyExists(key) => write!(formatter, "object already exists: {key}"),
            Self::PermissionDenied(message) => write!(formatter, "permission denied: {message}"),
            Self::Unavailable(message) => write!(formatter, "storage unavailable: {message}"),
            Self::Corrupt(message) => write!(formatter, "storage integrity failure: {message}"),
            Self::Unsupported(message) => write!(formatter, "unsupported operation: {message}"),
            Self::Backend(message) => write!(formatter, "storage backend error: {message}"),
        }
    }
}

impl std::error::Error for StorageError {}

/// The operations Rebeqah needs from an object store.
///
/// Methods are synchronous so the rest of the crate stays runtime-agnostic and
/// the CLI does not become an async program. Adapters may own an internal
/// runtime; they must not require callers to enter one.
pub trait ObjectStorage: Send + Sync {
    fn capabilities(&self) -> StorageCapabilities;

    /// Create or replace an object.
    fn put(&self, key: &ObjectKey, data: &[u8]) -> Result<ObjectMeta, StorageError>;

    /// Create only when absent, without a separate HEAD-then-PUT race.
    fn put_if_absent(&self, key: &ObjectKey, data: &[u8]) -> Result<PutOutcome, StorageError>;

    fn get(&self, key: &ObjectKey) -> Result<Vec<u8>, StorageError>;

    fn get_range(&self, key: &ObjectKey, range: Range<u64>) -> Result<Vec<u8>, StorageError>;

    fn head(&self, key: &ObjectKey) -> Result<ObjectMeta, StorageError>;

    /// Raw string-prefix listing, not path-segment listing. Results are sorted
    /// by key. `limit` of zero means "no explicit limit".
    fn list_prefix(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectMeta>, StorageError>;

    /// Deletion is available to storage policy and administration. Callers must
    /// not use it to propagate repository deletions between peers.
    fn delete(&self, key: &ObjectKey) -> Result<(), StorageError>;

    /// Create-if-absent from a local file (e.g. a staged upload) without
    /// loading it whole where the backend can avoid it. The default reads the
    /// file into memory; filesystem storage links it into place.
    fn put_if_absent_file(
        &self,
        key: &ObjectKey,
        file: &std::path::Path,
    ) -> Result<PutOutcome, StorageError> {
        let bytes = std::fs::read(file)
            .map_err(|error| StorageError::Backend(format!("read staged upload: {error}")))?;
        self.put_if_absent(key, &bytes)
    }
}

/// Portable in-memory object store for wasm hosts, tests and staging.
/// Atomic and ranged; it never claims durable publication.
#[derive(Default)]
pub struct MemoryObjectStorage {
    objects: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    weak: bool,
}

impl MemoryObjectStorage {
    pub fn new() -> Self {
        Self::default()
    }

    /// Model a backend without atomic create-if-absent, like the filesystem
    /// store on media without hard links.
    pub fn without_atomic_create(mut self) -> Self {
        self.weak = true;
        self
    }

    fn objects(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, std::collections::BTreeMap<String, Vec<u8>>>, StorageError>
    {
        self.objects
            .lock()
            .map_err(|_| StorageError::Unavailable("memory store lock poisoned".into()))
    }

    fn meta(key: &str, bytes: &[u8]) -> ObjectMeta {
        ObjectMeta {
            key: key.to_owned(),
            size: bytes.len() as u64,
            last_modified: None,
            etag: None,
        }
    }
}

impl ObjectStorage for MemoryObjectStorage {
    fn capabilities(&self) -> StorageCapabilities {
        StorageCapabilities {
            atomic_create_if_absent: !self.weak,
            owner_only_permissions: true,
            durable_publication: false,
            range_reads: true,
            raw_prefix_listing: true,
            max_key_bytes: MAX_KEY_BYTES,
            transactions: false,
            maximum_object_bytes: None,
            encrypted_at_rest: false,
            independent_recovery: false,
            resumable: false,
        }
    }

    fn put(&self, key: &ObjectKey, data: &[u8]) -> Result<ObjectMeta, StorageError> {
        self.objects()?
            .insert(key.as_str().to_owned(), data.to_vec());
        Ok(Self::meta(key.as_str(), data))
    }

    fn put_if_absent(&self, key: &ObjectKey, data: &[u8]) -> Result<PutOutcome, StorageError> {
        let mut objects = self.objects()?;
        Ok(match objects.get(key.as_str()) {
            Some(existing) => PutOutcome::AlreadyExists(Self::meta(key.as_str(), existing)),
            None => {
                objects.insert(key.as_str().to_owned(), data.to_vec());
                PutOutcome::Created(Self::meta(key.as_str(), data))
            }
        })
    }

    fn get(&self, key: &ObjectKey) -> Result<Vec<u8>, StorageError> {
        self.objects()?
            .get(key.as_str())
            .cloned()
            .ok_or_else(|| StorageError::NotFound(key.as_str().to_owned()))
    }

    fn get_range(&self, key: &ObjectKey, range: Range<u64>) -> Result<Vec<u8>, StorageError> {
        if range.start >= range.end {
            return Err(StorageError::InvalidKey(format!(
                "empty or inverted range {}..{}",
                range.start, range.end
            )));
        }
        let objects = self.objects()?;
        let bytes = objects
            .get(key.as_str())
            .ok_or_else(|| StorageError::NotFound(key.as_str().to_owned()))?;
        let len = bytes.len() as u64;
        if range.start >= len {
            return Err(StorageError::Backend(format!(
                "range {}..{} starts beyond {len} bytes of {}",
                range.start,
                range.end,
                key.as_str()
            )));
        }
        Ok(bytes[range.start as usize..range.end.min(len) as usize].to_vec())
    }

    fn head(&self, key: &ObjectKey) -> Result<ObjectMeta, StorageError> {
        self.objects()?
            .get(key.as_str())
            .map(|bytes| Self::meta(key.as_str(), bytes))
            .ok_or_else(|| StorageError::NotFound(key.as_str().to_owned()))
    }

    fn list_prefix(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectMeta>, StorageError> {
        validate_prefix(prefix)?;
        let objects = self.objects()?;
        let found = objects
            .range(prefix.to_owned()..)
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, bytes)| Self::meta(key, bytes));
        Ok(if limit > 0 {
            found.take(limit).collect()
        } else {
            found.collect()
        })
    }

    fn delete(&self, key: &ObjectKey) -> Result<(), StorageError> {
        self.objects()?
            .remove(key.as_str())
            .map(|_| ())
            .ok_or_else(|| StorageError::NotFound(key.as_str().to_owned()))
    }
}

#[cfg(test)]
mod capability_contract_tests {
    use super::*;
    #[test]
    fn memory_does_not_claim_persistent_storage_guarantees() {
        let c = MemoryObjectStorage::default().capabilities();
        assert!(!c.durable_publication && !c.transactions && !c.encrypted_at_rest);
        assert!(!c.independent_recovery && !c.resumable);
        assert_eq!(c.maximum_object_bytes, None);
    }
}
