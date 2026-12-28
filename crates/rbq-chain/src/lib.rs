//! Offline immutable event DAG. Integrity is not authorization.
mod canonical;
mod cbor;
mod dag;
mod fields;
mod pack;

pub use canonical::canonical_json;
pub use dag::Dag;
pub use fields::{Candidate, Conflict, Field, FieldState, FieldValue, Lww, Presence};
pub use pack::{Encoding, Pack};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;

pub const SCHEMA: &str = "rbq.chain-entry.v1";
pub const MAX_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_DEPTH: usize = 64;
pub type Result<T> = std::result::Result<T, Error>;

/// Errors contain no input strings or payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidEntry,
    InvalidJson,
    InvalidCbor,
    NonCanonical,
    DigestMismatch,
    TooLarge,
    TooDeep,
    SecretMaterial,
    Incomplete,
    InvalidClock,
    SequenceGap,
    SequenceFork,
    InvalidField,
    Compression,
    MetadataMismatch,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub schema: String,
    pub topic: String,
    pub author: String,
    pub seq: u64,
    pub lamport: u64,
    pub parents: Vec<String>,
    pub kind: String,
    pub at: String,
    pub body: Value,
    pub digest: String,
}
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Entry { contents: [REDACTED] }")
    }
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub(crate) fn is_hex(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn secret(s: &str) -> bool {
    s.contains("rbm_") || s.contains("rbs_")
}

/// Shared reversible key for validated topics. Segments use a separate
/// container namespace and cannot shadow individual entry objects.
pub fn topic_key(topic: &str) -> String {
    topic
        .replace('_', "_5f")
        .replace(':', "_3a")
        .replace('/', "_2f")
}
impl Entry {
    /// Validate and seal a caller-supplied logical entry; no data is fabricated.
    pub fn seal(mut self) -> Result<Self> {
        self.digest.clear();
        self.digest = self.compute_digest()?;
        self.verify()?;
        Ok(self)
    }
    fn validate(&self) -> Result<()> {
        let (name, channel) = self.topic.split_once('/').ok_or(Error::InvalidEntry)?;
        let id = name
            .strip_prefix("piece:")
            .or_else(|| name.strip_prefix("room:"))
            .ok_or(Error::InvalidEntry)?;
        if self.schema != SCHEMA
            || !is_hex(id, 1, 128)
            || channel.is_empty()
            || channel.len() > 64
            || !channel
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !self
                .author
                .strip_prefix("replica:")
                .is_some_and(|s| is_hex(s, 16, 64))
            || self.seq == 0
            || self.lamport == 0
            || !self.body.is_object()
            || self.kind.split('.').count() < 2
            || !self.kind.split('.').all(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
            || !self.at.ends_with('Z')
            || chrono::DateTime::parse_from_rfc3339(&self.at).is_err()
            || self.parents.iter().any(|p| !is_hex(p, 64, 64))
            || self
                .parents
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.parents.len()
        {
            return Err(Error::InvalidEntry);
        }
        Ok(())
    }
    /// Canonical nostoi-v1 digest preimage (the entry without `digest`).
    pub fn canonical_unsigned(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut v = serde_json::to_value(self).map_err(|_| Error::InvalidJson)?;
        v.as_object_mut()
            .ok_or(Error::InvalidJson)?
            .remove("digest");
        canonical_json(&v)
    }
    pub fn compute_digest(&self) -> Result<String> {
        Ok(hash(&self.canonical_unsigned()?))
    }
    pub fn verify(&self) -> Result<()> {
        if !is_hex(&self.digest, 64, 64) {
            return Err(Error::InvalidEntry);
        }
        if self.compute_digest()? != self.digest {
            return Err(Error::DigestMismatch);
        }
        Ok(())
    }
    /// Complete canonical JSON representation, including digest.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        self.verify()?;
        canonical_json(&serde_json::to_value(self).map_err(|_| Error::InvalidJson)?)
    }
    /// Strict canonical JSON input avoids duplicate-key and numeric spelling ambiguity.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| Error::InvalidJson)?;
        if canonical_json(&value)? != bytes {
            return Err(Error::NonCanonical);
        }
        let entry: Self = serde_json::from_value(value).map_err(|_| Error::InvalidEntry)?;
        entry.verify()?;
        Ok(entry)
    }
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        self.verify()?;
        cbor::encode_entry(self)
    }
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        cbor::decode_entry(bytes)
    }
    /// Decode strictly and verify the canonical JSON identity before returning JSON.
    pub fn cbor_to_json(bytes: &[u8]) -> Result<Vec<u8>> {
        Self::from_cbor(bytes)?.to_json()
    }
    /// Bijective escaping into existing RBQ ObjectKey grammar; no storage side effects.
    pub fn storage_key(&self) -> Result<rebsync_core::storage::ObjectKey> {
        self.verify()?;
        rebsync_core::storage::ObjectKey::parse(&format!(
            "chain/{}/{}",
            topic_key(&self.topic),
            self.digest
        ))
        .map_err(|_| Error::InvalidEntry)
    }
}
