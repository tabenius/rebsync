//! RS-1 immutable revision bindings. Trusted callers select the domain, enforce
//! grants and validate provenance with RB-1. No logical ID becomes a store key.
use crate::blob::{BlobRecipe, ingest, reconstruct};
use crate::cas::{Cas, ChunkRef, MAX_CHUNK_BYTES};
use crate::rbq_contract::MAX_OBJECT_BYTES;
use crate::receipt::{Event, SignedReceipt};
use anyhow::{Result, ensure};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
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

/// The publisher must route encrypted content through its dedicated sealed path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    Plain,
    Edge,
}

/// Whole-body identity. Only nonempty direct bodies have a matching CAS chunk.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    domain: String,
    sha256: String,
    size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    schema: String,
    kind: Kind,
    id: String,
    payload: Payload,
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
    let name = if let Some((name, slug)) = name.split_once('-') {
        ensure!(
            (1..=128).contains(&slug.len())
                && slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "invalid piece slug"
        );
        name
    } else {
        name
    };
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
                ensure!(id.len() == 64 && hex(id), "invalid edge id");
                ensure!((1..=MAX_EDGE).contains(&size), "invalid edge size");
            }
        }
        Ok(())
    }

    fn check_publish(self, id: &str, data: &[u8]) -> Result<()> {
        #[derive(Deserialize)]
        struct Header {
            schema: String,
        }
        if let Ok(header) = serde_json::from_slice::<Header>(data) {
            ensure!(
                !matches!(
                    header.schema.as_str(),
                    crate::sealed_template::SCHEMA | crate::case_share::PACKAGE_SCHEMA
                ),
                "sealed object requires its own store"
            );
        }
        self.check_edge(id, data)
    }

    fn check_edge(self, id: &str, data: &[u8]) -> Result<()> {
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
pub fn publish(cas: &Cas<'_>, content: Content, id: &str, data: &[u8]) -> Result<ChunkRef> {
    publish_after(cas, content, id, data, None)
}

/// A parent is a verified binding, never the head inferred from a listing.
pub fn publish_after(
    cas: &Cas<'_>,
    content: Content,
    id: &str,
    data: &[u8],
    parent: Option<&ChunkRef>,
) -> Result<ChunkRef> {
    let kind = match content {
        Content::Plain => Kind::Node,
        Content::Edge => Kind::Edge,
    };
    let size = data.len() as u64;
    ensure!(size <= MAX_CHUNK_BYTES, "oversized payload");
    kind.check(id, size)?;
    let parent = if let Some(pin) = parent {
        let prior = decode(cas, pin)?;
        ensure!(prior.kind == kind && prior.id == id, "foreign parent");
        Some(pin.sha256().to_owned())
    } else {
        None
    };
    kind.check_publish(id, data)?;
    let (sha256, recipe) = if data.is_empty() {
        (EMPTY_SHA256.to_owned(), None)
    } else if data.len() > MAX_OBJECT_BYTES {
        let recipe = ingest(cas, data, MAX_OBJECT_BYTES as u64)?;
        let raw = serde_json::to_vec(&recipe)?;
        ensure!(raw.len() <= MAX_OBJECT_BYTES, "recipe too large");
        (recipe.sha256, Some(cas.put(&raw)?.reference))
    } else {
        (cas.put(data)?.reference.sha256().to_owned(), None)
    };
    let payload = Payload {
        domain: cas.domain().into(),
        sha256,
        size,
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
    payload: Payload,
    bytes: Vec<u8>,
}

impl Readback {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn subject(&self) -> &str {
        &self.payload.sha256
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
    let mut bytes = Vec::new();
    let payload = stream(cas, pin, kind, id, &mut bytes)?;
    Ok(Readback {
        binding: pin.clone(),
        payload,
        bytes,
    })
}

/// Stream to a private temporary target. On error even a complete output
/// may have failed whole-body verification. Publish only after success.
pub fn read_to(
    cas: &Cas<'_>,
    pin: &ChunkRef,
    kind: Kind,
    id: &str,
    out: &mut impl Write,
) -> Result<()> {
    stream(cas, pin, kind, id, out)?;
    Ok(())
}

fn stream(
    cas: &Cas<'_>,
    pin: &ChunkRef,
    kind: Kind,
    id: &str,
    out: &mut impl Write,
) -> Result<Payload> {
    let binding = decode(cas, pin)?;
    ensure!(binding.kind == kind && binding.id == id, "wrong revision");
    let payload = binding.payload;
    if let Some(root) = binding.recipe {
        let recipe = BlobRecipe::from_json(&cas.read_verified(&root)?)?;
        ensure!(
            recipe.domain == cas.domain()
                && recipe.size == payload.size
                && recipe.sha256 == payload.sha256
                && recipe.chunk_bytes == MAX_OBJECT_BYTES as u64,
            "wrong recipe"
        );
        reconstruct(cas, &recipe, out)?;
    } else if payload.size != 0 {
        let chunk = ChunkRef::new(&payload.domain, &payload.sha256, payload.size)?;
        let bytes = cas.read_verified(&chunk)?;
        binding.kind.check_edge(id, &bytes)?;
        out.write_all(&bytes)?;
    }
    Ok(payload)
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
    ensure!(payload.domain == cas.domain(), "foreign payload");
    ensure!(
        payload.size <= MAX_CHUNK_BYTES && payload.sha256.len() == 64 && hex(&payload.sha256),
        "invalid payload descriptor"
    );
    ensure!(
        payload.size != 0 || payload.sha256 == EMPTY_SHA256,
        "invalid empty digest"
    );
    binding.kind.check(&binding.id, payload.size)?;
    ensure!(
        binding.recipe.is_some() == (payload.size > MAX_OBJECT_BYTES as u64),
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
    pub skipped: Vec<(ChunkRef, &'static str)>,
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
    let mut skipped = Vec::new();
    for pin in pins {
        if pin.domain() != cas.domain() {
            skipped.push((pin.clone(), "wrong-domain"));
            continue;
        }
        let Ok(binding) = decode(cas, pin) else {
            skipped.push((pin.clone(), "invalid-binding"));
            continue;
        };
        // Other logical ids share the domain inventory; they are not damage.
        if binding.kind != kind || binding.id != id {
            continue;
        }
        if let Some(parent) = binding.parent {
            parents.insert(parent);
        }
        revisions.insert(pin.sha256().to_owned(), pin.clone());
    }
    skipped.sort_unstable_by(|(a, reason_a), (b, reason_b)| {
        (a.domain(), a.sha256(), a.size(), reason_a).cmp(&(
            b.domain(),
            b.sha256(),
            b.size(),
            reason_b,
        ))
    });
    let complete = inventory_complete
        && skipped.is_empty()
        && parents.iter().all(|p| revisions.contains_key(p));
    let heads = revisions
        .iter()
        .filter(|(digest, _)| !parents.contains(*digest))
        .map(|(_, pin)| pin.clone())
        .collect();
    Ok(History {
        revisions: revisions.into_values().collect(),
        heads,
        complete,
        skipped,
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
    fn mixed_inventory_keeps_valid_history() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let other = Cas::new(&store, OTHER)?;
        let id = "piece:a";
        let good = publish(&cas, Content::Plain, id, b"one")?;
        let bad = cas.put(b"unparseable fixture")?.reference;
        let foreign = publish(&cas, Content::Plain, "draft:b", b"two")?;
        let outside = publish(&other, Content::Plain, id, b"one")?;
        let mut pins = [bad.clone(), good.clone(), foreign.clone(), outside.clone()];
        let h = rebuild(&cas, &pins, true, Kind::Node, id)?;
        assert!(!h.complete);
        assert_eq!(h.revisions, [good]);
        assert_eq!(h.heads, h.revisions);
        assert_eq!(h.skipped.len(), 2);
        assert!(h.skipped.contains(&(bad, "invalid-binding")));
        assert!(!h.skipped.iter().any(|(pin, _)| pin == &foreign));
        assert!(h.skipped.contains(&(outside, "wrong-domain")));
        pins.reverse();
        let reversed = rebuild(&cas, &pins, true, Kind::Node, id)?;
        assert_eq!(h.skipped, reversed.skipped);
        assert_eq!(h.heads, reversed.heads);
        assert_eq!(h.revisions, reversed.revisions);
        assert!(!reversed.complete);
        Ok(())
    }

    #[test]
    fn other_ids_in_a_complete_inventory_keep_it_complete() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let mine = publish(&cas, Content::Plain, "piece:a", b"one")?;
        let theirs = publish(&cas, Content::Plain, "draft:b", b"two")?;
        let h = rebuild(&cas, &[theirs, mine.clone()], true, Kind::Node, "piece:a")?;
        assert!(h.complete);
        assert!(h.skipped.is_empty());
        assert_eq!(h.heads, [mine]);
        Ok(())
    }

    #[test]
    fn declared_content_controls_storage_kind() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = "piece:a";
        let data = br#"{"envelope":"provenance.edge.v1"}"#;
        let pin = publish(&cas, Content::Plain, id, data)?;
        assert_eq!(read(&cas, &pin, Kind::Node, id)?.bytes(), data);
        assert!(publish(&cas, Content::Edge, id, data).is_err());
        let sealed = br#"{"schema":"ragbaz.arendepaket-krypterat/v1"}"#;
        assert!(publish(&cas, Content::Plain, id, sealed).is_err());
        Ok(())
    }

    #[test]
    fn empty_node_and_descriptor_validation() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = "draft:a";
        let pin = publish(&cas, Content::Plain, id, b"")?;
        let mut binding = decode(&cas, &pin)?;
        assert!(binding.recipe.is_none());
        assert_eq!(binding.payload.size, 0);
        let empty = read(&cas, &pin, Kind::Node, id)?;
        assert!(empty.bytes().is_empty());
        assert_eq!(empty.subject(), EMPTY_SHA256);
        assert!(publish(&cas, Content::Edge, &"a".repeat(64), b"").is_err());
        for (size, digest) in [
            (0, "a".repeat(64)),
            (1, "A".repeat(64)),
            (MAX_CHUNK_BYTES + 1, "a".repeat(64)),
        ] {
            binding.payload.size = size;
            binding.payload.sha256 = digest;
            let bad = cas.put(&serde_json::to_vec(&binding)?)?.reference;
            assert!(decode(&cas, &bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn slug_is_bounded_and_cosmetic() -> Result<()> {
        assert_eq!(piece_link("d/a1-editor-2")?, piece_link("d/a1")?);
        assert_eq!(piece_link(&format!("d/a-{}", "x".repeat(128)))?, "piece:a");
        assert!(piece_link(&format!("d/a-{}", "x".repeat(129))).is_err());
        for bad in [
            "d/a-", "d/-x", "d/z-x", "d/a-X", "d/a-x_y", "d/a-å", "d/a-x/y", "d/a-x?",
        ] {
            assert!(piece_link(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn streaming_checks_the_final_digest_after_writing() -> Result<()> {
        #[derive(Default)]
        struct Writes(Vec<usize>);
        impl Write for Writes {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.push(buf.len());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = "piece:a";
        let data = vec![42; MAX_OBJECT_BYTES + 1];
        let pin = publish(&cas, Content::Plain, id, &data)?;
        let mut out = Writes::default();
        read_to(&cas, &pin, Kind::Node, id, &mut out)?;
        assert_eq!(out.0, [MAX_OBJECT_BYTES, 1]);

        let mut binding = decode(&cas, &pin)?;
        let root = binding.recipe.as_ref().unwrap();
        let mut recipe = BlobRecipe::from_json(&cas.read_verified(root)?)?;
        recipe.chunks[1] = cas.put(b"x")?.reference;
        binding.recipe = Some(cas.put(&serde_json::to_vec(&recipe)?)?.reference);
        let bad = cas.put(&serde_json::to_vec(&binding)?)?.reference;
        let mut partial = Vec::new();
        assert!(read_to(&cas, &bad, Kind::Node, id, &mut partial).is_err());
        assert_eq!(partial.len(), data.len());
        assert_eq!(partial.last(), Some(&b'x'));
        assert!(read(&cas, &bad, Kind::Node, id).is_err());
        Ok(())
    }

    #[test]
    fn recipe_boundary_and_substitution() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let id = "piece:abcd";
        let mut data = vec![42; MAX_OBJECT_BYTES];
        let direct = publish(&cas, Content::Plain, id, &data)?;
        assert!(decode(&cas, &direct)?.recipe.is_none());
        assert_eq!(read(&cas, &direct, Kind::Node, id)?.bytes(), data);

        data.push(1);
        let first = publish(&cas, Content::Plain, id, &data)?;
        let mut binding = decode(&cas, &first)?;
        let recipe = binding.recipe.as_ref().unwrap();
        // Independent SHA-256 vector for 262144 copies of 0x2a followed by 0x01.
        let digest = "e23d2ef130e436481f60de8625afce354a8e9cd084fc25bcb27616e991dd1137";
        let observed = read(&cas, &first, Kind::Node, id)?;
        assert_eq!(observed.bytes(), data);
        assert_eq!(observed.subject(), digest);
        assert_eq!(observed.evidence(), first.sha256());
        assert_eq!(binding.payload.sha256, digest);
        assert_ne!(recipe.sha256(), digest);
        assert_ne!(first.sha256(), recipe.sha256());
        assert_ne!(first.sha256(), digest);

        // A valid recipe of equal size sharing the first chunk still belongs
        // to another revision. An internally consistent pin cannot excuse it.
        data[MAX_OBJECT_BYTES] = 2;
        let second = publish(&cas, Content::Plain, id, &data)?;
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
        let root = publish(&cas, Content::Plain, id, &data)?;
        let binding = decode(&cas, &root)?;
        assert!(binding.recipe.is_some());
        assert_eq!(read(&cas, &root, Kind::Node, id)?.bytes(), data);
        let a = publish_after(&cas, Content::Plain, id, b"one", Some(&root))?;
        let b = publish_after(&cas, Content::Plain, id, b"two", Some(&root))?;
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
        assert!(publish(&cas, Content::Plain, id, sealed).is_err());
        Ok(())
    }

    #[test]
    fn immutable_revisions_and_scoped_pins() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let other = Cas::new(&store, OTHER)?;
        let id = "draft:de00";
        let a = publish(&cas, Content::Plain, id, b"hello")?;
        assert_eq!(a, publish(&cas, Content::Plain, id, b"hello")?);
        let b = publish(&cas, Content::Plain, id, b"edit")?;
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
            assert!(publish(&cas, Content::Plain, bad, b"x").is_err());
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
        let pin = publish(&cas, Content::Edge, &id, &data)?;
        assert_eq!(read(&cas, &pin, Kind::Edge, &id)?.bytes(), data);
        assert!(publish(&cas, Content::Edge, &"b".repeat(64), &data).is_err());
        assert!(publish(&cas, Content::Edge, &id, b"{}").is_err());
        assert!(publish(&cas, Content::Edge, &id, &vec![0; 65537]).is_err());
        Ok(())
    }

    #[test]
    fn signed_observation_cannot_move_between_equal_payloads() -> Result<()> {
        let store = MemoryObjectStorage::new();
        let cas = Cas::new(&store, DOMAIN)?;
        let open = |id| {
            let pin = publish(&cas, Content::Plain, id, b"same")?;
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
