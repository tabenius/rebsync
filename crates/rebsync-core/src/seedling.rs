//! RBQ bridge for a *locally available* Seedling ZIP representation.
//! Exact outer-byte verification only; the manifest's inner file hashes must
//! independently pass the portable Seedling verifier before calling this.
//! No IO, transfer, receipt fabrication, or destination authorization.
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};

use crate::evacuation::{Class, Fidelity, Recoverability, Unit, Utility};

fn lowercase_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
/// Turn a previously verified Seedling ZIP into an exact RBQ evacuation unit.
/// Caller must separately authenticate origin/manifest and authorize destination.
pub fn exact_seedling_unit(
    capsule_bytes: &[u8],
    unit_id: &str,
    expected_sha256: &str,
    private: bool,
    importance: u8,
    urgency: u8,
) -> Result<Unit> {
    ensure!(
        lowercase_hex(unit_id, 32),
        "Seedling unit ID must be 32 lowercase hex chars"
    );
    ensure!(
        lowercase_hex(expected_sha256, 64),
        "Seedling checksum must be 64 lowercase hex chars"
    );
    ensure!(
        !capsule_bytes.is_empty() && capsule_bytes.len() <= 32 * 1024 * 1024,
        "Seedling ZIP exceeds size bounds"
    );
    ensure!(
        (1..=100).contains(&importance) && urgency <= 3,
        "invalid owner ranking"
    );
    let actual = format!("{:x}", Sha256::digest(capsule_bytes));
    ensure!(
        actual == expected_sha256,
        "Seedling representation SHA-256 mismatch"
    );
    Ok(Unit {
        id: unit_id.to_owned(),
        original_sha256: actual.clone(),
        transfer_sha256: actual,
        bytes: capsule_bytes.len() as u64,
        class: Class::Original,
        recoverability: Recoverability::Difficult,
        fidelity: Fidelity::Exact,
        exact_required: true,
        utility: Utility::Standalone,
        private,
        importance,
        urgency,
        rebuild_minutes: 0,
        requires: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_seedling_mapping_preserves_digest_and_has_no_receipt() {
        let zip = b"fixture-capsule";
        let digest = format!("{:x}", Sha256::digest(zip));
        let unit = exact_seedling_unit(
            zip,
            "0123456789abcdef0123456789abcdef",
            &digest,
            true,
            80,
            2,
        )
        .unwrap();
        assert_eq!(unit.bytes, zip.len() as u64);
        assert!(unit.private);
        assert_eq!(unit.original_sha256, unit.transfer_sha256);
        assert!(unit.exact_required);
        assert!(unit.requires.is_empty());
    }
    #[test]
    fn rejects_tampered_content() {
        let digest = format!("{:x}", Sha256::digest(b"original"));
        let error = exact_seedling_unit(
            b"altered",
            "0123456789abcdef0123456789abcdef",
            &digest,
            true,
            80,
            2,
        )
        .unwrap_err();
        assert!(error.to_string().contains("mismatch"));
    }
    #[test]
    fn rejects_unscoped_or_invalid_identity() {
        let digest = format!("{:x}", Sha256::digest(b"abc"));
        assert!(exact_seedling_unit(b"abc", "not-a-valid-id", &digest, false, 50, 0).is_err());
    }
}
