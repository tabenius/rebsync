//! Case shares, `ragbaz.arendedelning/v1` (ragbaz-common `docs/CASE-SHARE.md`):
//! a gift that gives one named recipient access to one encrypted case.
//!
//! Verification only. This module checks who signed what, for whom, until
//! when, and that stored ciphertext is exactly what was signed. It holds no
//! X25519 key and cannot open a case. A valid share is not proof that the
//! service still delivers it: revocation lives with the owning service.
//!
//! The JavaScript implementation in ragbaz-common and this one must agree on
//! `contracts/vendor/case-share.v1.vectors.json`.
use crate::gift::{self, Refusal};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const PACKAGE_SCHEMA: &str = "ragbaz.arendepaket-krypterat/v1";
pub const SHARE_SCHEMA: &str = "ragbaz.arendedelning/v1";
/// Constant, because storage operators can read a gift's subject.
pub const SUBJECT: &str = "Delat ärende";
pub const PART_BYTES: u64 = 256 * 1024;
pub const MAX_PARTS: usize = 128;
pub const MAX_PACKAGE_BYTES: u64 = PART_BYTES * MAX_PARTS as u64;

/// Why a share was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareRefusal {
    /// The gift envelope itself did not verify.
    Gift(Refusal),
    /// Correctly signed, but not a case share this version understands.
    MalformedShare,
}

impl ShareRefusal {
    /// The stable reason code shared with the JavaScript verifier.
    pub fn code(self) -> &'static str {
        match self {
            Self::Gift(refusal) => refusal.code(),
            Self::MalformedShare => "malformed_share",
        }
    }
}

impl std::fmt::Display for ShareRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ShareRefusal {}

/// What the recipient may send back; never a right to change the owner's case.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Lasa,
    Kommentera,
    Foresla,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Content {
    Arendepaket,
    Kommentar,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub sha256: String,
    pub size: u64,
}

/// The stored ciphertext a share is about.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub schema: String,
    pub id: String,
    pub sha256: String,
    pub size: u64,
    pub delar: Vec<Part>,
}

/// The case key, wrapped to the recipient's X25519 key.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedKey {
    #[serde(rename = "type")]
    pub kind: String,
    pub recipient: String,
    pub epk: String,
    pub iv: String,
    pub wrapped: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub schema: String,
    pub paket: Package,
    pub nyckel: WrappedKey,
    pub behorighet: Permission,
    pub innehall: Content,
    /// The share this one answers. Required to be present, even when null.
    #[serde(deserialize_with = "Option::deserialize")]
    pub svar_pa: Option<String>,
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonical padded base64 of exactly `length` bytes.
fn is_base64(text: &str, length: usize) -> bool {
    STANDARD
        .decode(text)
        .is_ok_and(|bytes| bytes.len() == length)
}

impl WrappedKey {
    fn well_formed(&self) -> bool {
        self.kind == "x25519"
            && is_base64(&self.recipient, 32)
            && is_base64(&self.epk, 32)
            && is_base64(&self.iv, 12)
            && is_base64(&self.wrapped, 48)
    }
}

impl Package {
    fn well_formed(&self) -> bool {
        let last = self.delar.len().wrapping_sub(1);
        self.schema == PACKAGE_SCHEMA
            && is_uuid(&self.id)
            && is_sha256(&self.sha256)
            && (1..=MAX_PARTS).contains(&self.delar.len())
            && self.delar.iter().enumerate().all(|(i, part)| {
                is_sha256(&part.sha256)
                    && (1..=PART_BYTES).contains(&part.size)
                    && (i == last || part.size == PART_BYTES)
            })
            && self.delar.iter().map(|part| part.size).sum::<u64>() == self.size
    }

    /// Whether `bytes` are exactly the ciphertext that was signed.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size && format!("{:x}", Sha256::digest(bytes)) == self.sha256
    }
}

/// Parse the signed text strictly; only its canonical spelling is accepted, so
/// two parsers cannot disagree on what was signed.
pub fn parse(text: &str) -> Option<Share> {
    let value: Value = serde_json::from_str(text).ok()?;
    if gift::canonical_json(&value).ok()? != text {
        return None;
    }
    let share: Share = serde_json::from_value(value).ok()?;
    let answer = share.svar_pa.is_some();
    let valid = share.schema == SHARE_SCHEMA
        && share.paket.well_formed()
        && share.nyckel.well_formed()
        && share.svar_pa.as_deref().is_none_or(is_uuid)
        // A comment only exists as an answer, and an answer grants nothing.
        && (answer || share.innehall != Content::Kommentar)
        && (!answer || share.behorighet == Permission::Lasa);
    valid.then_some(share)
}

/// Verify a share at unix time `now`. `recipient`, when given, is the
/// verifying party's `{format, value}` Ed25519 key and must be the one named.
pub fn verify(
    envelope: &Value,
    now: i64,
    recipient: Option<&Value>,
) -> Result<Share, ShareRefusal> {
    gift::verify(envelope, now, recipient).map_err(ShareRefusal::Gift)?;
    let artifact = envelope["artifact"]
        .as_object()
        .ok_or(ShareRefusal::MalformedShare)?;
    let one_recipient = envelope["recipient_public_keys"]
        .as_array()
        .is_some_and(|keys| keys.len() == 1);
    if !envelope["id"].as_str().is_some_and(is_uuid)
        || envelope["subject"].as_str() != Some(SUBJECT)
        || !one_recipient
        || artifact.len() != 1
        || envelope.get("invitation").is_some()
    {
        return Err(ShareRefusal::MalformedShare);
    }
    artifact
        .get("text")
        .and_then(Value::as_str)
        .and_then(parse)
        .ok_or(ShareRefusal::MalformedShare)
}
