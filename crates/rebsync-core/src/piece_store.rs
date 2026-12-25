//! RS-1 immutable revision bindings. Trusted callers select the domain, enforce
//! grants and validate provenance with RB-1. No logical ID becomes a store key.
use crate::blob::{BlobRecipe, ingest};
use crate::cas::{Cas, ChunkRef};
use crate::rbq_contract::MAX_OBJECT_BYTES;
use crate::receipt::{Event, SignedReceipt};
use anyhow::{Result, ensure};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipe: Option<ChunkRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent: Option<String>,
}

// Parse just the two storage discriminators. Governance owns the rest.
#[derive(Deserialize)]
struct EdgeHeader {
    envelope: String,
    id: String,
}

fn hex(name: &str) -> bool {
    name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A short link names a piece. Its domain and access are supplied separately.
pub fn piece_link(link: &str) -> Result<String> {
    let name = link.strip_prefix("d/").unwrap_or_default();
    let id = format!("piece:{name}");
    Kind::Node.check(&id, 1)?;
    Ok(id)
}

impl Kind {
    fn check(self, id: &str, size: u64) -> Result<()> {
        match self {
            Self::Node => {
                let (scheme, name) = id.split_once(':').unwrap_or_default();
                ensure!(
                    (1..=128).contains(&name.len())
                        && match scheme {
                            "piece" | "draft" => hex(name),
                            "change-set" => name
                                .bytes()
                                .all(|b| { b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') }),
                            _ => false,
                        },
                    "invalid logical reference"
                );
            }
            Self::Edge => {
                ensure!(
                    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "invalid edge id"
                );
                ensure!(size <= MAX_EDGE, "oversized edge");
            }
        }
        Ok(())
    }

    fn check_header(self, id: &str, data: &[u8]) -> Result<()> {
        if self == Self::Node {
            #[derive(Deserialize)]
            struct Header {
                schema: String,
            }
            if let Ok(header) = serde_json::from_slice::<Header>(data) {
                ensure!(
                    !matches!(
                        header.schema.as_str(),
                        "ragbaz.mallinstans-krypterad/v1" | "ragbaz.arendepaket-krypterat/v1"
                    ),
                    "sealed object requires its own store"
                );
            }
        }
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
    publish_after(cas, kind, id, data, None)
}

/// A parent is a verified binding, never the head inferred from a listing.
pub fn publish_after(
    cas: &Cas<'_>,
    kind: Kind,
    id: &str,
    data: &[u8],
    parent: Option<&ChunkRef>,
) -> Result<ChunkRef> {
    kind.check(id, data.len() as u64)?;
    let parent = if let Some(pin) = parent {
        let prior = decode(cas, pin)?;
        ensure!(prior.kind == kind && prior.id == id, "foreign parent");
        Some(pin.sha256().to_owned())
    } else {
        None
    };
    kind.check_header(id, data)?;
    let (payload, recipe) = if data.len() > MAX_OBJECT_BYTES {
        let digest = format!("{:x}", Sha256::digest(data));
        let payload = ChunkRef::new(cas.domain(), &digest, data.len() as u64)?;
        let recipe = ingest(cas, data, MAX_OBJECT_BYTES as u64)?;
        let raw = serde_json::to_vec(&recipe)?;
        ensure!(raw.len() <= MAX_OBJECT_BYTES, "recipe too large");
        (payload, Some(cas.put(&raw)?.reference))
    } else {
        (cas.put(data)?.reference, None)
    };
    let binding = Binding {
        schema: SCHEMA.into(),
        kind,
        id: id.into(),
        payload,
        recipe,
        parent,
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
    let binding = decode(cas, pin)?;
    ensure!(binding.kind == kind && binding.id == id, "wrong revision");
    let payload = binding.payload;
    let bytes = if let Some(root) = binding.recipe {
        let recipe = BlobRecipe::from_json(&cas.read_verified(&root)?)?;
        ensure!(
            recipe.domain == cas.domain()
                && recipe.size == payload.size()
                && recipe.sha256 == payload.sha256()
                && recipe.chunk_bytes == MAX_OBJECT_BYTES as u64,
            "wrong recipe"
        );
        let mut bytes = Vec::with_capacity(recipe.size as usize);
        for chunk in recipe.chunks {
            bytes.extend_from_slice(&cas.read_verified(&chunk)?);
        }
        ensure!(
            format!("{:x}", Sha256::digest(&bytes)) == payload.sha256(),
            "reconstructed digest mismatch"
        );
        bytes
    } else {
        cas.read_verified(&payload)?
    };
    kind.check_header(id, &bytes)?;
    Ok(Readback {
        binding: pin.clone(),
        payload,
        bytes,
    })
}

fn decode(cas: &Cas<'_>, pin: &ChunkRef) -> Result<Binding> {
    ensure!(pin.domain() == cas.domain(), "foreign binding");
    ensure!(pin.size() <= MAX_BINDING, "oversized binding");
    let raw = cas.read_verified(pin)?;
    let binding: Binding = serde_json::from_slice(&raw)?;
    ensure!(
        binding.schema == SCHEMA && serde_json::to_vec(&binding)? == raw,
        "unknown or noncanonical binding"
    );
    let payload = &binding.payload;
    ensure!(payload.domain() == cas.domain(), "foreign payload");
    binding.kind.check(&binding.id, payload.size())?;
    ensure!(
        binding.recipe.is_some() == (payload.size() > MAX_OBJECT_BYTES as u64),
        "wrong storage form"
    );
    if let Some(root) = &binding.recipe {
        ensure!(
            root.domain() == cas.domain() && root.size() <= MAX_OBJECT_BYTES as u64,
            "invalid recipe reference"
        );
    }
    if let Some(parent) = &binding.parent {
        ensure!(parent.len() == 64 && hex(parent), "bad parent");
    }
    Ok(binding)
}

/// An authorized inventory of binding pins only. A partial page can never
/// establish a single winning revision. Read still verifies payload bytes.
#[derive(Debug)]
pub struct History {
    pub revisions: Vec<ChunkRef>,
    pub heads: Vec<ChunkRef>,
    pub complete: bool,
}

pub fn rebuild(
    cas: &Cas<'_>,
    pins: &[ChunkRef],
    inventory_complete: bool,
    kind: Kind,
    id: &str,
) -> Result<History> {
    kind.check(id, 1)?;
    let mut revisions = BTreeMap::new();
    let mut parents = BTreeSet::new();
    for pin in pins {
        let binding = decode(cas, pin)?;
        if binding.kind == kind && binding.id == id {
            if let Some(parent) = binding.parent {
                parents.insert(parent);
            }
            revisions.insert(pin.sha256().to_owned(), pin.clone());
        }
    }
    let complete = inventory_complete && parents.iter().all(|p| revisions.contains_key(p));
    let heads = revisions
        .iter()
        .filter(|(digest, _)| !parents.contains(*digest))
        .map(|(_, pin)| pin.clone())
        .collect();
    Ok(History {
        revisions: revisions.into_values().collect(),
        heads,
        complete,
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
    fn recipe_boundary_and_substitution() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = "piece:abcd";
        let mut data = vec![42; MAX_OBJECT_BYTES];
        let direct = publish(&cas, Kind::Node, id, &data)?;
        assert!(decode(&cas, &direct)?.recipe.is_none());
        assert_eq!(read(&cas, &direct, Kind::Node, id)?.bytes(), data);

        data.push(1);
        let first = publish(&cas, Kind::Node, id, &data)?;
        let mut binding = decode(&cas, &first)?;
        let recipe = binding.recipe.as_ref().unwrap();
        // Independent SHA-256 vector for 262144 copies of 0x2a followed by 0x01.
        let digest = "e23d2ef130e436481f60de8625afce354a8e9cd084fc25bcb27616e991dd1137";
        let observed = read(&cas, &first, Kind::Node, id)?;
        assert_eq!(observed.bytes(), data);
        assert_eq!(observed.subject(), digest);
        assert_eq!(observed.evidence(), first.sha256());
        assert_eq!(binding.payload.sha256(), digest);
        assert_ne!(recipe.sha256(), digest);
        assert_ne!(first.sha256(), recipe.sha256());
        assert_ne!(first.sha256(), digest);

        // A valid recipe of equal size sharing the first chunk still belongs
        // to another revision. An internally consistent pin cannot excuse it.
        data[MAX_OBJECT_BYTES] = 2;
        let second = publish(&cas, Kind::Node, id, &data)?;
        binding.recipe = decode(&cas, &second)?.recipe;
        let swapped = cas.put(&serde_json::to_vec(&binding)?)?.reference;
        assert!(read(&cas, &swapped, Kind::Node, id).is_err());
        assert_eq!(read(&cas, &second, Kind::Node, id)?.bytes(), data);
        Ok(())
    }

    #[test]
    fn recipe_branches_and_partial_inventory() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = &piece_link("d/9f3a2c71")?;
        assert_eq!(id, "piece:9f3a2c71");
        assert!(piece_link("d/../secret").is_err());
        let data = vec![42; MAX_OBJECT_BYTES + 1];
        let root = publish(&cas, Kind::Node, id, &data)?;
        let binding = decode(&cas, &root)?;
        assert!(binding.recipe.is_some());
        assert_eq!(read(&cas, &root, Kind::Node, id)?.bytes(), data);
        let a = publish_after(&cas, Kind::Node, id, b"one", Some(&root))?;
        let b = publish_after(&cas, Kind::Node, id, b"two", Some(&root))?;
        let mut pins = vec![root, a.clone(), b.clone()];
        let history = rebuild(&cas, &pins, true, Kind::Node, id)?;
        assert!(history.complete);
        assert_eq!(history.revisions.len(), 3);
        assert_eq!(history.heads.len(), 2);
        pins.reverse();
        assert_eq!(
            rebuild(&cas, &pins, false, Kind::Node, id)?.heads,
            history.heads
        );
        assert!(!rebuild(&cas, &pins, false, Kind::Node, id)?.complete);
        assert!(!rebuild(&cas, &[a, b], true, Kind::Node, id)?.complete);
        let sealed = br#"{"schema":"ragbaz.mallinstans-krypterad/v1"}"#;
        assert!(publish(&cas, Kind::Node, id, sealed).is_err());
        Ok(())
    }

    #[test]
    fn immutable_revisions_and_scoped_pins() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let other = Cas::new(&store, OTHER)?;
        let id = "draft:de00";
        let a = publish(&cas, Kind::Node, id, b"hello")?;
        assert_eq!(a, publish(&cas, Kind::Node, id, b"hello")?);
        let b = publish(&cas, Kind::Node, id, b"edit")?;
        assert_ne!(a, b);
        assert_eq!(read(&cas, &a, Kind::Node, id)?.bytes(), b"hello");
        assert_eq!(read(&cas, &b, Kind::Node, id)?.bytes(), b"edit");
        let body = String::from_utf8(cas.read_verified(&a)?)?;
        assert!(include_str!("../../../docs/piece-store.md").contains(&body));
        assert!(read(&other, &a, Kind::Node, id).is_err());
        assert!(read(&cas, &a, Kind::Node, "piece:de00").is_err());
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
            "from": "piece:beef", "to": "draft:de00", "at": 1,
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
        let a = open("piece:a11a")?;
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
