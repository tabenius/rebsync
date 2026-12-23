//! Sealed filled templates, `ragbaz.mallinstans-krypterad/v1` (format owned by
//! pieces.ragbaz, `docs/MALLAR.md`): a letter template filled in with a
//! person's details and encrypted in their browser.
//!
//! Verification only, without a key. This module checks that bytes have the
//! sealed shape, so plaintext is refused, and that a stored object is named by
//! its own SHA-256. It cannot open a template, and it cannot tell whether a
//! passphrase or a file recovery code works.
//!
//! The JavaScript validator that Pieces and Dash use and this one must agree on
//! `contracts/sealed-template.v1.vectors.json`.
use crate::receipt::{Event, ReceiptBody};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "ragbaz.mallinstans-krypterad/v1";
/// Where Dash keeps sealed templates in the owner's private RBQ repository.
pub const KEY_PREFIX: &str = "mallar/v1/pieces/";
pub const OBSERVATION_SCHEMA: &str = "rbq.sealed-template.v1";
pub const MAX_ENVELOPE_BYTES: usize = 245_760;
pub const MAX_CIPHERTEXT_BYTES: usize = 180_000;
pub const MAX_RECIPIENTS: usize = 8;
pub const MIN_ITERATIONS: u32 = 600_000;
pub const MAX_ITERATIONS: u32 = 2_000_000;

/// Why bytes were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedRefusal {
    TooLarge,
    /// Not a sealed template this version understands, plaintext included.
    Malformed,
    /// Sealed correctly, but stored under a key that is not its own digest.
    KeyMismatch,
}

impl SealedRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Malformed => "malformed_sealed_template",
            Self::KeyMismatch => "key_mismatch",
        }
    }
}

impl std::fmt::Display for SealedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SealedRefusal {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    id: String,
    cipher: String,
    iv: String,
    ciphertext: String,
    recipients: Vec<Recipient>,
}

/// v1 has passphrase entries only: the owner's passphrase and, optionally, the
/// file's own recovery code. An account recovery code is never one of them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    #[serde(rename = "type")]
    kind: String,
    kdf: Kdf,
    iv: String,
    wrapped: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    name: String,
    hash: String,
    iterations: u32,
    salt: String,
}

/// Canonical padded base64 of `min..=max` bytes.
fn is_base64(text: &str, min: usize, max: usize) -> bool {
    STANDARD
        .decode(text)
        .is_ok_and(|bytes| (min..=max).contains(&bytes.len()))
}

fn is_uuid_v4(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

impl Recipient {
    fn well_formed(&self) -> bool {
        self.kind == "passphrase"
            && self.kdf.name == "PBKDF2"
            && self.kdf.hash == "SHA-256"
            && (MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.kdf.iterations)
            && is_base64(&self.kdf.salt, 16, 16)
            && is_base64(&self.iv, 12, 12)
            && is_base64(&self.wrapped, 48, 48)
    }
}

impl Envelope {
    fn well_formed(&self) -> bool {
        self.schema == SCHEMA
            && self.cipher == "AES-256-GCM"
            && is_uuid_v4(&self.id)
            && is_base64(&self.iv, 12, 12)
            // The 16-byte tag and at least one byte of content.
            && is_base64(&self.ciphertext, 17, MAX_CIPHERTEXT_BYTES)
            && (1..=MAX_RECIPIENTS).contains(&self.recipients.len())
            && self.recipients.iter().all(Recipient::well_formed)
    }
}

/// All that storage may know about a sealed template: its name, digest and
/// size. Its canonical JSON is the evidence a receipt retains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Observation {
    pub schema: &'static str,
    pub key: String,
    pub sha256: String,
    pub size: u64,
}

/// Check that `bytes` are a sealed template, without opening it.
pub fn observe(bytes: &[u8]) -> Result<Observation, SealedRefusal> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(SealedRefusal::TooLarge);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| SealedRefusal::Malformed)?;
    if !envelope.well_formed() {
        return Err(SealedRefusal::Malformed);
    }
    let sha256 = format!("{:x}", Sha256::digest(bytes));
    Ok(Observation {
        schema: OBSERVATION_SCHEMA,
        key: format!("{KEY_PREFIX}{sha256}.json"),
        sha256,
        size: bytes.len() as u64,
    })
}

/// Check an object read back from storage, also that `key` is its own name.
pub fn observe_object(key: &str, bytes: &[u8]) -> Result<Observation, SealedRefusal> {
    let observation = observe(bytes)?;
    if observation.key != key {
        return Err(SealedRefusal::KeyMismatch);
    }
    Ok(observation)
}

impl Observation {
    /// The exact evidence bytes to retain beside a receipt.
    pub fn evidence(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("strings and an integer")
    }

    /// An unsigned receipt body: these exact bytes were read back and verified.
    /// It says nothing about the content, the owner or who may read it.
    pub fn receipt_body(
        &self,
        chain: &str,
        sequence: u64,
        previous: Option<String>,
        observed_ms: u64,
    ) -> ReceiptBody {
        ReceiptBody {
            schema: "rbq.substrate-receipt.v1".into(),
            chain: chain.into(),
            sequence,
            previous,
            subject: self.sha256.clone(),
            evidence: format!("{:x}", Sha256::digest(self.evidence())),
            event: Event::ChunkVerified,
            observed_ms,
        }
    }
}
