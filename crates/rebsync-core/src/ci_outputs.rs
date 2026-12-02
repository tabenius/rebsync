//! Verify explicitly selected CI-output recipes against the original manifest.
//! This is local original-byte verification, not retention or remote recovery.
use crate::blob::{RecipeStore, verify_oci_blob};
use crate::cas::Cas;
use crate::storage::ObjectStorage;
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Manifest {
    schema: String,
    commit: String,
    run_id: String,
    objects: Vec<Output>,
}

#[derive(Deserialize)]
struct Output {
    key: String,
    sha256: String,
    size: u64,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The caller selects an authorized storage/domain and exact object-key ->
/// recipe-ID bindings. No implicit listing, ingest, publication, or network.
/// Report contains no storage keys, recipe identifiers, or domains.
pub fn verify_ci_outputs(
    storage: &dyn ObjectStorage,
    domain: &str,
    manifest_bytes: &[u8],
    bindings: &BTreeMap<String, String>,
    max_bytes: u64,
) -> Result<Value> {
    ensure!(manifest_bytes.len() <= 256 * 1024, "manifest exceeds limit");
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)?;
    ensure!(
        manifest.schema == "ragbaz.ci.outputs/1"
            && (hex(&manifest.commit, 40) || hex(&manifest.commit, 64))
            && !manifest.run_id.is_empty()
            && manifest.run_id.len() <= 64
            && manifest.run_id.bytes().all(|b| b.is_ascii_digit())
            && manifest.objects.len() <= 64,
        "invalid CI manifest"
    );
    let mut keys = BTreeSet::new();
    let mut total = 0u64;
    for output in &manifest.objects {
        ensure!(
            !output.key.is_empty()
                && output.key.len() <= 1024
                && !output.key.starts_with('/')
                && !output
                    .key
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                && !output
                    .key
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
                && keys.insert(output.key.as_str())
                && hex(&output.sha256, 64),
            "invalid output descriptor"
        );
        total = total
            .checked_add(output.size)
            .ok_or_else(|| anyhow::anyhow!("size overflow"))?;
    }
    ensure!(
        total <= max_bytes.min(256 * 1024 * 1024),
        "verification budget exceeded"
    );
    ensure!(
        bindings
            .iter()
            .all(|(key, id)| keys.contains(key.as_str()) && hex(id, 64)),
        "invalid recipe binding"
    );
    let store = RecipeStore::new(storage, domain)?;
    let cas = Cas::new(storage, domain)?;
    let mut verified = 0usize;
    let mut verified_bytes = 0u64;
    let mut not_bound = 0usize;
    let mut not_verified = 0usize;
    for output in &manifest.objects {
        let Some(id) = bindings.get(&output.key) else {
            not_bound += 1;
            continue;
        };
        let result = store.load(id).and_then(|recipe| {
            verify_oci_blob(
                &cas,
                &recipe,
                &format!("sha256:{}", output.sha256),
                output.size,
                max_bytes,
            )
        });
        if result.is_ok() {
            verified += 1;
            verified_bytes += output.size;
        } else {
            not_verified += 1;
        }
    }
    Ok(json!({
        "schema": "rbq.ci-output-preservation.v1",
        "observed_at": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        "manifest_sha256": format!("{:x}", Sha256::digest(manifest_bytes)),
        "commit": manifest.commit,
        "run_id": manifest.run_id,
        "objects": manifest.objects.len(),
        "declared_bytes": total,
        "verified_objects": verified,
        "verified_bytes": verified_bytes,
        "not_bound": not_bound,
        "not_verified": not_verified,
        "scope": "selected-store-original-bytes",
        "remote_recovery": "not-assessed"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::ingest;
    use crate::storage::MemoryObjectStorage;

    #[test]
    fn exact_manifest_binding_not_presence() -> Result<()> {
        let storage = MemoryObjectStorage::new();
        let domain = "0123456789abcdef0123456789abcdef";
        let cas = Cas::new(&storage, domain)?;
        let recipe = ingest(&cas, &b"hello"[..], 4)?;
        let (id, _) = RecipeStore::new(&storage, domain)?.publish(&recipe)?;
        let manifest = serde_json::to_vec(&json!({
            "schema": "ragbaz.ci.outputs/1", "commit": "a".repeat(40), "run_id": "1",
            "objects": [{"key":"out.bin","sha256":recipe.sha256,"size":5}]
        }))?;
        let bindings = BTreeMap::from([("out.bin".into(), id)]);
        let result = verify_ci_outputs(&storage, domain, &manifest, &bindings, 5)?;
        assert_eq!(result["verified_objects"], 1);
        assert_eq!(result["remote_recovery"], "not-assessed");
        assert_eq!(
            verify_ci_outputs(&storage, domain, &manifest, &BTreeMap::new(), 5)?["not_bound"],
            1
        );
        assert!(verify_ci_outputs(&storage, domain, &manifest, &bindings, 4).is_err());
        storage.delete(&recipe.chunks[0].key()?)?;
        let result = verify_ci_outputs(&storage, domain, &manifest, &bindings, 5)?;
        assert_eq!(result["verified_objects"], 0);
        assert_eq!(result["not_verified"], 1);
        Ok(())
    }
}
