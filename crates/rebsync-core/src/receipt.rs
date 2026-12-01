//! Signed, hash-linked substrate observations. Signatures establish who
//! asserted an event, not whether the event is true or the chain is complete.
//! Callers must pin trusted keys and a checkpoint independently.
use crate::cas::ChunkRef;
use crate::{ObjectKey, ObjectStorage, PutOutcome};
use anyhow::{Result, ensure};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    ChunkVerified,
    BlobVerified,
    SnapshotReadable,
    RepositoryChecked,
    RestoreCompared,
    Checkpoint,
}

impl Event {
    fn code(self) -> u8 {
        match self {
            Self::ChunkVerified => 1,
            Self::BlobVerified => 2,
            Self::SnapshotReadable => 3,
            Self::RepositoryChecked => 4,
            Self::RestoreCompared => 5,
            Self::Checkpoint => 6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBody {
    pub schema: String,
    pub chain: String,
    pub sequence: u64,
    pub previous: Option<String>,
    /// SHA-256 of exact subject bytes (or an explicitly identified descriptor).
    pub subject: String,
    /// SHA-256 of separately retained evidence, not an inline claim of success.
    pub evidence: String,
    pub event: Event,
    /// Claimed UTC epoch milliseconds, not a trusted timestamp.
    pub observed_ms: u64,
}

impl ReceiptBody {
    pub fn id(&self) -> Result<[u8; 32]> {
        ensure!(
            self.schema == "rbq.substrate-receipt.v1",
            "unknown receipt schema"
        );
        ChunkRef::new(&self.chain, &self.subject, 1)?;
        ChunkRef::new(&self.chain, &self.evidence, 1)?;
        ensure!(
            self.sequence <= 9_007_199_254_740_991 && self.observed_ms <= 9_007_199_254_740_991,
            "integer exceeds interoperable range"
        );
        ensure!(
            (self.sequence == 0) == self.previous.is_none(),
            "invalid genesis/predecessor"
        );
        let mut h = Sha256::new();
        h.update(b"rbq.substrate-receipt.v1\0");
        h.update(self.chain.as_bytes());
        h.update(self.sequence.to_be_bytes());
        match &self.previous {
            Some(previous) => {
                ChunkRef::new(&self.chain, previous, 1)?;
                h.update([1]);
                h.update(previous.as_bytes());
            }
            None => h.update([0]),
        }
        h.update(self.subject.as_bytes());
        h.update(self.evidence.as_bytes());
        h.update([self.event.code()]);
        h.update(self.observed_ms.to_be_bytes());
        Ok(h.finalize().into())
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(result, "{b:02x}").expect("write to String");
    }
    result
}

fn decode_signature(value: &str) -> Result<[u8; 64]> {
    ensure!(
        value.len() == 128
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid signature encoding"
    );
    let mut bytes = [0; 64];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16)?;
    }
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub body: ReceiptBody,
    /// SHA-256 of the raw Ed25519 public key, not an authority declaration.
    pub signer: String,
    pub signature: String,
}

impl SignedReceipt {
    pub fn sign(body: ReceiptBody, key: &SigningKey) -> Result<Self> {
        let id = body.id()?;
        let signer = hex(&Sha256::digest(key.verifying_key().as_bytes()));
        let signature = hex(&key.sign(&id).to_bytes());
        Ok(Self {
            body,
            signer,
            signature,
        })
    }

    pub fn verify(&self, trusted: &VerifyingKey) -> Result<String> {
        let id = self.body.id()?;
        ensure!(
            self.signer == hex(&Sha256::digest(trusted.as_bytes())),
            "untrusted signer"
        );
        trusted.verify_strict(
            &id,
            &Signature::from_bytes(&decode_signature(&self.signature)?),
        )?;
        Ok(hex(&id))
    }

    /// Check the exact successor of an independently trusted previous entry.
    /// This does not prove that there are no other forks or a newer tail.
    pub fn verify_successor(
        &self,
        previous: &SignedReceipt,
        trusted: &VerifyingKey,
    ) -> Result<String> {
        let previous_id = previous.verify(trusted)?;
        let current_id = self.verify(trusted)?;
        ensure!(
            self.body.chain == previous.body.chain
                && previous.body.sequence.checked_add(1) == Some(self.body.sequence)
                && self.body.previous.as_deref() == Some(previous_id.as_str()),
            "receipt does not extend expected predecessor"
        );
        Ok(current_id)
    }
}

/// A small externally retained anchor to a specific signed receipt.
/// This is not a complete retained-root checkpoint or a proof of latest head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptCheckpoint {
    pub schema: String,
    pub domain: String,
    pub chain: String,
    pub sequence: u64,
    pub body_id: String,
    pub signer: String,
}

const MAX_RECEIPT_BYTES: u64 = 8192;

/// Per-chain immutable sequence slots over a trusted storage adapter.
/// No global head lookup, deletion, key enrollment or witness service.
/// Callers retain the expected previous checkpoint independently.
pub struct ReceiptLog<'a> {
    storage: &'a dyn ObjectStorage,
    domain: String,
    chain: String,
    trusted: VerifyingKey,
}

impl<'a> ReceiptLog<'a> {
    pub fn new(
        storage: &'a dyn ObjectStorage,
        domain: &str,
        chain: &str,
        trusted: VerifyingKey,
    ) -> Result<Self> {
        let zero = "0".repeat(64);
        ChunkRef::new(domain, &zero, 1)?;
        ChunkRef::new(chain, &zero, 1)?;
        Ok(Self {
            storage,
            domain: domain.into(),
            chain: chain.into(),
            trusted,
        })
    }

    fn key(&self, sequence: u64) -> Result<ObjectKey> {
        ensure!(
            sequence <= 9_007_199_254_740_991,
            "sequence exceeds wire range"
        );
        Ok(ObjectKey::parse(&format!(
            "cas/v1/domains/{}/receipts/{}/sequence/{sequence:020}.json",
            self.domain, self.chain
        ))?)
    }

    fn anchor(&self, entry: &SignedReceipt) -> Result<ReceiptCheckpoint> {
        ensure!(entry.body.chain == self.chain, "wrong receipt chain");
        Ok(ReceiptCheckpoint {
            schema: "rbq.receipt-checkpoint.v1".into(),
            domain: self.domain.clone(),
            chain: self.chain.clone(),
            sequence: entry.body.sequence,
            body_id: entry.verify(&self.trusted)?,
            signer: entry.signer.clone(),
        })
    }

    pub fn load(&self, sequence: u64) -> Result<SignedReceipt> {
        ensure!(
            self.storage.capabilities().range_reads,
            "range reads required"
        );
        let key = self.key(sequence)?;
        let size = self.storage.head(&key)?.size;
        ensure!(
            (1..=MAX_RECEIPT_BYTES).contains(&size),
            "invalid receipt size"
        );
        let bytes = self.storage.get_range(&key, 0..size)?;
        ensure!(bytes.len() as u64 == size, "invalid receipt range length");
        let entry: SignedReceipt = serde_json::from_slice(&bytes)?;
        ensure!(entry.body.sequence == sequence, "wrong sequence slot");
        self.anchor(&entry)?;
        Ok(entry)
    }

    /// Check that the exact externally pinned observation still exists.
    /// Failure may mean deletion, corruption, replacement or unavailability.
    pub fn verify_checkpoint(&self, expected: &ReceiptCheckpoint) -> Result<SignedReceipt> {
        ensure!(
            expected.schema == "rbq.receipt-checkpoint.v1"
                && expected.domain == self.domain
                && expected.chain == self.chain,
            "wrong checkpoint scope"
        );
        let entry = self.load(expected.sequence)?;
        ensure!(self.anchor(&entry)? == *expected, "checkpoint mismatch");
        Ok(entry)
    }

    /// Append exactly after a caller-supplied trusted anchor, or create
    /// genesis when explicitly given None. The same signed entry is
    /// idempotent, but a different winner at the sequence is a conflict.
    /// Does not discover whether an independently newer tail exists.
    pub fn append_after(
        &self,
        expected: Option<&ReceiptCheckpoint>,
        entry: &SignedReceipt,
    ) -> Result<ReceiptCheckpoint> {
        let caps = self.storage.capabilities();
        ensure!(
            caps.atomic_create_if_absent && caps.range_reads,
            "atomic create and ranges required"
        );
        let anchor = self.anchor(entry)?;
        if let Some(expected) = expected {
            let previous = self.verify_checkpoint(expected)?;
            entry.verify_successor(&previous, &self.trusted)?;
        } else {
            ensure!(
                entry.body.sequence == 0 && entry.body.previous.is_none(),
                "genesis required"
            );
        }
        let bytes = serde_json::to_vec(entry)?;
        ensure!(
            bytes.len() as u64 <= MAX_RECEIPT_BYTES,
            "receipt exceeds size limit"
        );
        let key = self.key(entry.body.sequence)?;
        match self.storage.put_if_absent(&key, &bytes)? {
            PutOutcome::Created(_) | PutOutcome::AlreadyExists(_) => {}
        }
        let winner = self.load(entry.body.sequence)?;
        ensure!(winner == *entry, "receipt slot conflict; no overwrite");
        Ok(anchor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "storage-object-store")]
    #[test]
    fn immutable_sequence_slots_and_external_anchor_detect_forks() -> Result<()> {
        let root = tempfile::tempdir()?;
        let storage = crate::FsObjectStorage::open(root.path())?;
        let domain = "0123456789abcdef0123456789abcdef";
        let chain = "1234567890abcdef1234567890abcdef";
        let key = SigningKey::from_bytes(&[7; 32]);
        let log = ReceiptLog::new(&storage, domain, chain, key.verifying_key())?;
        let body = ReceiptBody {
            schema: "rbq.substrate-receipt.v1".into(),
            chain: chain.into(),
            sequence: 0,
            previous: None,
            subject: "a".repeat(64),
            evidence: "b".repeat(64),
            event: Event::BlobVerified,
            observed_ms: 10,
        };
        let first = SignedReceipt::sign(body.clone(), &key)?;
        let anchor = log.append_after(None, &first)?;
        assert_eq!(log.append_after(None, &first)?, anchor);
        let mut next = body;
        next.sequence = 1;
        next.previous = Some(anchor.body_id.clone());
        let second = SignedReceipt::sign(next.clone(), &key)?;
        let second_anchor = log.append_after(Some(&anchor), &second)?;
        assert_eq!(log.verify_checkpoint(&second_anchor)?, second);
        next.evidence = "c".repeat(64);
        let fork = SignedReceipt::sign(next, &key)?;
        assert!(log.append_after(Some(&anchor), &fork).is_err());
        assert_eq!(log.load(1)?, second);
        // A raw backend administrator can still truncate or corrupt a chain.
        // The independently retained anchor detects the missing entry.
        storage.delete(&log.key(1)?)?;
        assert!(log.verify_checkpoint(&second_anchor).is_err());
        assert_eq!(log.verify_checkpoint(&anchor)?, first);
        Ok(())
    }

    #[test]
    fn signed_chain_detects_mutation_and_wrong_predecessor() -> Result<()> {
        let key = SigningKey::from_bytes(&[7; 32]);
        let body = ReceiptBody {
            schema: "rbq.substrate-receipt.v1".into(),
            chain: "0123456789abcdef0123456789abcdef".into(),
            sequence: 0,
            previous: None,
            subject: "a".repeat(64),
            evidence: "b".repeat(64),
            event: Event::BlobVerified,
            observed_ms: 10,
        };
        let first = SignedReceipt::sign(body.clone(), &key)?;
        let id = first.verify(&key.verifying_key())?;
        let mut next = body;
        next.sequence = 1;
        next.previous = Some(id);
        let second = SignedReceipt::sign(next.clone(), &key)?;
        second.verify_successor(&first, &key.verifying_key())?;
        let mut changed = second.clone();
        changed.body.event = Event::RestoreCompared;
        assert!(changed.verify(&key.verifying_key()).is_err());
        assert!(
            second
                .verify(&SigningKey::from_bytes(&[8; 32]).verifying_key())
                .is_err()
        );
        next.previous = Some("c".repeat(64));
        let fork = SignedReceipt::sign(next, &key)?;
        assert!(fork.verify_successor(&first, &key.verifying_key()).is_err());
        Ok(())
    }
}
