//! RS-1 immutable revision bindings. Trusted callers select the domain, enforce
//! grants and validate provenance with RB-1. No logical ID becomes a store key.
use crate::cas::{Cas, ChunkRef};
use crate::receipt::{Event, SignedReceipt};
use anyhow::{Result, ensure};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

const SCHEMA: &str = "rbq.piece-binding.v1";
const MAX_BINDING: u64 = 1024;
const MAX_EDGE: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[serde(rename = "node")]
    Node,
    #[serde(rename = "provenance.edge.v1")]
    Edge,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    schema: String,
    kind: Kind,
    id: String,
    payload: ChunkRef,
}

// Parse just the two storage discriminators. Governance owns the rest.
#[derive(Deserialize)]
struct EdgeHeader {
    envelope: String,
    id: String,
}

impl Kind {
    fn check(self, id: &str, size: u64) -> Result<()> {
        match self {
            Self::Node => {
                let (scheme, name) = id.split_once(':').unwrap_or_default();
                ensure!(
                    matches!(scheme, "piece" | "draft" | "change-set")
                        && (1..=128).contains(&name.len())
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                    "invalid logical reference"
                );
            }
            Self::Edge => {
                ensure!(
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "invalid edge id"
                );
                ensure!(size <= MAX_EDGE, "oversized edge");
            }
        }
        Ok(())
    }

    fn check_header(self, id: &str, data: &[u8]) -> Result<()> {
        if self == Self::Edge {
            let header: EdgeHeader = serde_json::from_slice(data)?;
            ensure!(
                header.envelope == "provenance.edge.v1" && header.id == id,
                "edge header mismatch"
            );
        }
        Ok(())
    }
}

/// Publish immutable bytes, then their binding. An interrupted write may
/// leave an unindexed payload. The returned reference is not a grant.
pub fn publish(cas: &Cas<'_>, kind: Kind, id: &str, data: &[u8]) -> Result<ChunkRef> {
    kind.check(id, data.len() as u64)?;
    kind.check_header(id, data)?;
    let binding = Binding {
        schema: SCHEMA.into(),
        kind,
        id: id.into(),
        payload: cas.put(data)?.reference,
    };
    let encoded = serde_json::to_vec(&binding)?;
    ensure!(encoded.len() as u64 <= MAX_BINDING, "oversized binding");
    Ok(cas.put(&encoded)?.reference)
}

/// A local CAS readback. This does not confer governance authority.
pub struct Readback {
    binding: ChunkRef,
    payload: ChunkRef,
    bytes: Vec<u8>,
}

impl Readback {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn subject(&self) -> &str {
        self.payload.sha256()
    }

    pub fn evidence(&self) -> &str {
        self.binding.sha256()
    }

    /// Check this observation only. Verify chain continuity separately.
    pub fn verify_receipt(
        &self,
        receipt: &SignedReceipt,
        chain: &str,
        trusted: &VerifyingKey,
    ) -> Result<String> {
        let body = &receipt.body;
        ensure!(
            body.chain == chain
                && body.event == Event::ChunkVerified
                && body.subject == self.subject()
                && body.evidence == self.evidence(),
            "receipt does not cover this binding"
        );
        receipt.verify(trusted)
    }
}

/// Read exactly the externally pinned revision in an authorized domain.
pub fn read(cas: &Cas<'_>, pin: &ChunkRef, kind: Kind, id: &str) -> Result<Readback> {
    ensure!(pin.domain() == cas.domain(), "foreign binding");
    ensure!(pin.size() <= MAX_BINDING, "oversized binding");
    let raw = cas.read_verified(pin)?;
    let binding: Binding = serde_json::from_slice(&raw)?;
    ensure!(
        binding.schema == SCHEMA && serde_json::to_vec(&binding)? == raw,
        "unknown or noncanonical binding"
    );
    ensure!(binding.kind == kind && binding.id == id, "wrong revision");
    let payload = binding.payload;
    ensure!(payload.domain() == cas.domain(), "foreign payload");
    kind.check(id, payload.size())?;
    let bytes = cas.read_verified(&payload)?;
    kind.check_header(id, &bytes)?;
    Ok(Readback {
        binding: pin.clone(),
        payload,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::ReceiptBody;
    use crate::storage::MemoryObjectStorage;
    use ed25519_dalek::SigningKey;

    const DOMAIN: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "1123456789abcdef0123456789abcdef";

    #[test]
    fn immutable_revisions_and_scoped_pins() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let other = Cas::new(&store, OTHER)?;
        let id = "draft:demo";
        let a = publish(&cas, Kind::Node, id, b"hello")?;
        assert_eq!(a, publish(&cas, Kind::Node, id, b"hello")?);
        let b = publish(&cas, Kind::Node, id, b"edit")?;
        assert_ne!(a, b);
        assert_eq!(read(&cas, &a, Kind::Node, id)?.bytes(), b"hello");
        assert_eq!(read(&cas, &b, Kind::Node, id)?.bytes(), b"edit");
        let body = String::from_utf8(cas.read_verified(&a)?)?;
        assert!(include_str!("../../../docs/piece-store.md").contains(&body));
        assert!(read(&other, &a, Kind::Node, id).is_err());
        assert!(read(&cas, &a, Kind::Node, "piece:demo").is_err());
        assert!(read(&cas, &a, Kind::Edge, id).is_err());
        let foreign = other.put(body.as_bytes())?.reference;
        assert!(read(&other, &foreign, Kind::Node, id).is_err());
        let padded = cas.put(format!(" {body}").as_bytes())?.reference;
        assert!(read(&cas, &padded, Kind::Node, id).is_err());
        for bad in ["draft:", "piece:../private", "file:test", "change-set:a/b"] {
            assert!(publish(&cas, Kind::Node, bad, b"x").is_err());
        }
        Ok(())
    }

    #[test]
    fn edge_bytes_are_preserved_without_reinterpreting_relations() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = "a".repeat(64);
        let data = serde_json::to_vec(&serde_json::json!({
            "envelope": "provenance.edge.v1", "id": id, "relation": "refines",
            "from": "piece:plan", "to": "draft:demo", "at": 1,
            "produced_by": {"kind":"system", "id":"fixture"},
            "authorized_by": null, "chain_hash": null
        }))?;
        let pin = publish(&cas, Kind::Edge, &id, &data)?;
        assert_eq!(read(&cas, &pin, Kind::Edge, &id)?.bytes(), data);
        assert!(publish(&cas, Kind::Edge, &"b".repeat(64), &data).is_err());
        assert!(publish(&cas, Kind::Edge, &id, b"{}").is_err());
        assert!(publish(&cas, Kind::Edge, &id, &vec![0; 65537]).is_err());
        Ok(())
    }

    #[test]
    fn signed_observation_cannot_move_between_equal_payloads() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let open = |id| {
            let pin = publish(&cas, Kind::Node, id, b"same")?;
            read(&cas, &pin, Kind::Node, id)
        };
        let a = open("piece:alpha")?;
        let b = open("change-set:beta")?;
        assert_eq!(a.subject(), b.subject());
        let signing = SigningKey::from_bytes(&[7; 32]);
        let key = signing.verifying_key();
        let body = ReceiptBody {
            schema: "rbq.substrate-receipt.v1".into(),
            chain: DOMAIN.into(),
            sequence: 0,
            previous: None,
            subject: a.subject().into(),
            evidence: a.evidence().into(),
            event: Event::ChunkVerified,
            observed_ms: 1,
        };
        let signed = SignedReceipt::sign(body, &signing)?;
        a.verify_receipt(&signed, DOMAIN, &key)?;
        assert!(b.verify_receipt(&signed, DOMAIN, &key).is_err());
        assert!(a.verify_receipt(&signed, OTHER, &key).is_err());
        let wrong = SigningKey::from_bytes(&[8; 32]).verifying_key();
        assert!(a.verify_receipt(&signed, DOMAIN, &wrong).is_err());
        Ok(())
    }
}
