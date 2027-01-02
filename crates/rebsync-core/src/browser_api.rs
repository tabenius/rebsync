//! Portable JSON entry points for browser and native adapters.
//! These are target-neutral functions; a WASM host may export them via
//! wasm-bindgen or a WIT interface. No new transport authority is granted.
use anyhow::{Result, ensure};
use serde::Serialize;

use crate::evacuation::Request;
use crate::seedling::exact_seedling_unit;

/// Run the actual RBQ evacuation planner using bounded JSON input.
/// A plan does not authorize or perform transfers.
pub fn plan_evacuation_json(input: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        input.len() <= crate::evacuation::MAX_REQUEST_BYTES,
        "request too large"
    );
    let request = Request::from_json(input)?;
    let plan = request.plan()?;
    Ok(serde_json::to_vec(&plan)?)
}

/// Produce an exact Seedling unit for a previously verified capsule.
/// Accept raw bytes, not a JSON-encoded base64 data URI.
pub fn seedling_unit_json(
    bytes: &[u8],
    id: &str,
    expected_sha256: &str,
    private: bool,
    importance: u8,
    urgency: u8,
) -> Result<Vec<u8>> {
    let unit = exact_seedling_unit(bytes, id, expected_sha256, private, importance, urgency)?;
    Ok(serde_json::to_vec(&unit)?)
}

/// A uniform, read-only response envelope suitable for JS/WIT projections.
/// Success payloads must be valid JSON; errors contain no private bytes.
#[derive(Serialize)]
pub struct BrowserApiResponse<T: Serialize> {
    pub schema: &'static str,
    pub ok: bool,
    pub value: Option<T>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn seedling_json_roundtrip_preserves_rbq_field_names() {
        let bytes = b"test source";
        let digest = format!("{:x}", Sha256::digest(bytes));
        let result = seedling_unit_json(
            bytes,
            "0123456789abcdef0123456789abcdef",
            &digest,
            true,
            80,
            2,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(value["fidelity"], "exact");
        assert_eq!(value["exact_required"], true);
        assert_eq!(value["private"], true);
        assert_eq!(value["original_sha256"], digest);
    }
    #[test]
    fn rejects_invalid_evacuation_profile_without_side_effects() {
        assert!(plan_evacuation_json(br#"{"schema":"bad"}"#).is_err());
    }
}
