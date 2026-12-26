//! Offline append-only topics. No transport, credentials, or broker are owned here.
mod codec;
use anyhow::{Result, bail, ensure};
use chrono::{SecondsFormat, Utc};
pub use codec::{canonical, cbor};
use rebsync_core::storage::ObjectKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::Read,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

const LIMIT: usize = 64 * 1024 * 1024;
const OBJECT_LIMIT: usize = 262144;
fn hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn topic_prefix(topic: &str) -> Result<String> {
    let (id, channel) = topic
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid topic"))?;
    let (kind, id) = id
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid topic"))?;
    ensure!(
        matches!(kind, "piece" | "room") && hex(id) && id.len() <= 128 && safe(channel),
        "invalid topic"
    );
    Ok(format!("chain/{kind}-{id}/{channel}/"))
}
fn no_secrets(v: &Value) -> Result<()> {
    let bytes = canonical(v)?;
    ensure!(bytes.len() <= LIMIT, "body limit");
    ensure!(
        !bytes.windows(4).any(|s| s == b"rbm_" || s == b"rbs_"),
        "credential material rejected"
    );
    Ok(())
}

// TODO(WS4): replace with rbq-chain
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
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
        f.write_str("Entry([redacted])")
    }
}
impl Entry {
    fn identity(&self) -> Result<String> {
        let mut v = serde_json::to_value(self)?;
        v.as_object_mut().unwrap().remove("digest");
        Ok(codec::hash(&canonical(&v)?))
    }
    pub fn verify(&self) -> Result<()> {
        topic_prefix(&self.topic)?;
        let a = self.author.strip_prefix("replica:").unwrap_or("");
        ensure!(hex(a) && (16..=64).contains(&a.len()), "invalid author");
        ensure!(
            self.schema == "rbq.chain-entry.v1" && self.seq > 0 && self.lamport > 0,
            "invalid entry"
        );
        ensure!(
            self.kind.contains('.') && self.kind.split('.').all(safe),
            "invalid kind"
        );
        ensure!(self.body.is_object(), "object body required");
        no_secrets(&serde_json::to_value(self)?)?;
        ensure!(
            self.at.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(&self.at).is_ok(),
            "invalid UTC timestamp"
        );
        ensure!(
            self.parents.iter().all(|p| p.len() == 64 && hex(p))
                && self.parents.iter().collect::<BTreeSet<_>>().len() == self.parents.len(),
            "invalid parents"
        );
        ensure!(
            self.digest.len() == 64 && self.digest == self.identity()?,
            "digest mismatch"
        );
        Ok(())
    }
}

/// Snapshot version and keys must be atomic, complete, and monotonically additive.
/// Errors mean unavailable, never an empty inventory. Implementations must not expose
/// transport credentials in errors. Callers here replace adapter errors with static text.
/// TODO(WS1/WS2): adapt local repository transactions and replication notifications.
pub trait Repository: Send + Sync {
    fn list(&self) -> Result<(u64, Vec<String>)>;
    fn read(&self, key: &str) -> Result<Vec<u8>>;
    /// Atomic create-if-absent batch, conditional on repository version. False = retry.
    /// Identical objects are idempotent; different bytes at an existing key are errors.
    fn append(&self, version: u64, objects: &[(String, Vec<u8>)]) -> Result<bool>;
    /// Wake after version changes; tolerate spurious wakes, never miss a prior change.
    fn wait(&self, version: u64, timeout: Duration) -> Result<()>;
}
#[derive(Default)]
struct MemoryState {
    version: u64,
    objects: BTreeMap<String, Vec<u8>>,
}
/// Explicitly ephemeral adapter; applications must provide WS1 durable storage.
#[derive(Default)]
pub struct MemoryRepository {
    state: Mutex<MemoryState>,
    changed: Condvar,
}
impl Repository for MemoryRepository {
    fn list(&self) -> Result<(u64, Vec<String>)> {
        let s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("repository lock"))?;
        Ok((s.version, s.objects.keys().cloned().collect()))
    }
    fn read(&self, k: &str) -> Result<Vec<u8>> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("repository lock"))?
            .objects
            .get(k)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing object"))
    }
    fn append(&self, version: u64, objects: &[(String, Vec<u8>)]) -> Result<bool> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("repository lock"))?;
        if version != s.version {
            return Ok(false);
        }
        let mut pending = BTreeMap::new();
        for (k, v) in objects {
            ObjectKey::parse(k)?;
            ensure!(v.len() <= OBJECT_LIMIT, "object limit");
            if let Some(old) = s.objects.get(k).or_else(|| pending.get(k)) {
                ensure!(old == v, "immutable conflict");
            }
            pending.insert(k.clone(), v.clone());
        }
        let changed = pending.keys().any(|k| !s.objects.contains_key(k));
        if changed {
            s.version = s
                .version
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("version overflow"))?;
            s.objects.extend(pending);
            self.changed.notify_all();
        }
        Ok(true)
    }
    fn wait(&self, version: u64, timeout: Duration) -> Result<()> {
        let s = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("repository lock"))?;
        let _guard = self
            .changed
            .wait_timeout_while(s, timeout, |s| s.version == version)
            .map_err(|_| anyhow::anyhow!("repository lock"))?;
        Ok(())
    }
}

/// Envelope explicitly distinguishes stored representation from logical CBOR bytes.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Segment {
    pub schema: String,
    pub digest: String,
    pub encoding: String,
    pub sha256: String,
    pub size: u64,
    pub data: Vec<u8>,
}
impl fmt::Debug for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Segment([redacted])")
    }
}
impl Segment {
    pub fn encode(entries: &[Entry]) -> Result<Self> {
        ensure!(!entries.is_empty(), "empty segment");
        for e in entries {
            e.verify()?;
            ensure!(e.topic == entries[0].topic, "mixed topics");
        }
        let bytes = cbor(&serde_json::to_value(entries)?)?;
        ensure!(bytes.len() <= LIMIT, "segment limit");
        let zipped = if bytes.len() >= 256 {
            zstd::stream::encode_all(bytes.as_slice(), 3)?
        } else {
            Vec::new()
        };
        let compressed = !zipped.is_empty() && zipped.len() < bytes.len();
        Ok(Self {
            schema: "rbq.pubsub-segment.v1".into(),
            digest: codec::hash(&canonical(
                &json!({"schema":"rbq.pubsub-segment.v1","entries":entries}),
            )?),
            encoding: if compressed { "zstd" } else { "identity" }.into(),
            sha256: codec::hash(&bytes),
            size: bytes.len() as u64,
            data: if compressed { zipped } else { bytes },
        })
    }
    pub fn decode(&self) -> Result<Vec<Entry>> {
        ensure!(
            self.schema == "rbq.pubsub-segment.v1"
                && self.size <= LIMIT as u64
                && self.data.len() <= LIMIT,
            "invalid segment"
        );
        let reader: Box<dyn Read> = match self.encoding.as_str() {
            "identity" => Box::new(self.data.as_slice()),
            "zstd" => {
                let mut decoder = zstd::stream::read::Decoder::new(self.data.as_slice())
                    .map_err(|_| anyhow::anyhow!("invalid compression"))?;
                decoder.window_log_max(23)
                    .map_err(|_| anyhow::anyhow!("invalid compression window"))?;
                Box::new(decoder)
            },
            "gzip" => Box::new(flate2::read::MultiGzDecoder::new(self.data.as_slice())),
            _ => bail!("unknown encoding"),
        };
        let mut bytes = Vec::new();
        reader
            .take(self.size + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow::anyhow!("invalid compression"))?;
        ensure!(
            bytes.len() as u64 == self.size && codec::hash(&bytes) == self.sha256,
            "segment integrity"
        );
        let entries: Vec<Entry> = serde_json::from_value(codec::decode(&bytes)?)
            .map_err(|_| anyhow::anyhow!("invalid entries"))?;
        ensure!(!entries.is_empty(), "empty segment");
        for e in &entries {
            e.verify()?;
            ensure!(e.topic == entries[0].topic, "mixed topics");
        }
        ensure!(
            self.digest
                == codec::hash(&canonical(
                    &json!({"schema":"rbq.pubsub-segment.v1","entries":entries})
                )?),
            "segment identity mismatch"
        );
        Ok(entries)
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        let encoded = cbor(&serde_json::to_value(self)?)?;
        let mut value: ciborium::Value = ciborium::from_reader(encoded.as_slice())?;
        if let ciborium::Value::Map(ref mut pairs) = value {
            for (key, value) in pairs {
                if key.as_text() == Some("data") {
                    *value = ciborium::Value::Bytes(self.data.clone());
                }
            }
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&value, &mut bytes)?;
        Ok(bytes)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= OBJECT_LIMIT, "object limit");
        let mut value: ciborium::Value = ciborium::from_reader(bytes)
            .map_err(|_| anyhow::anyhow!("invalid segment envelope"))?;
        if let ciborium::Value::Map(ref mut pairs) = value {
            for (key, value) in pairs {
                if key.as_text() == Some("data") {
                    let ciborium::Value::Bytes(data) = value else {
                        bail!("segment bytes required")
                    };
                    *value = ciborium::Value::Array(
                        data.iter()
                            .map(|b| ciborium::Value::Integer((*b).into()))
                            .collect(),
                    );
                }
            }
        }
        let mut converted = Vec::new();
        ciborium::into_writer(&value, &mut converted)?;
        let json: Value = ciborium::from_reader(converted.as_slice())
            .map_err(|_| anyhow::anyhow!("invalid segment envelope"))?;
        let segment: Self = serde_json::from_value(json)
            .map_err(|_| anyhow::anyhow!("invalid segment envelope"))?;
        ensure!(segment.bytes()? == bytes, "noncanonical segment envelope");
        Ok(segment)
    }
}

#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    topic: String,
    delivered: BTreeSet<String>,
}
struct Snapshot {
    version: u64,
    entries: BTreeMap<String, Entry>,
    ordered: Vec<String>,
    missing: BTreeSet<String>,
}
fn order(entries: &BTreeMap<String, Entry>) -> Result<(Vec<String>, BTreeSet<String>)> {
    let missing = entries
        .values()
        .flat_map(|e| e.parents.iter())
        .filter(|p| !entries.contains_key(*p))
        .cloned()
        .collect();
    let mut slots = BTreeMap::new();
    for e in entries.values() {
        ensure!(
            slots.insert((&e.author, e.seq), &e.digest).is_none(),
            "author sequence fork"
        );
        for p in &e.parents {
            if let Some(parent) = entries.get(p) {
                ensure!(parent.lamport < e.lamport, "invalid causal clock");
            }
        }
    }
    let mut ordered = Vec::new();
    let mut done = BTreeSet::new();
    loop {
        let mut ready: Vec<_> = entries
            .values()
            .filter(|e| !done.contains(&e.digest) && e.parents.iter().all(|p| done.contains(p)))
            .collect();
        ready.sort_by_key(|e| (e.lamport, &e.digest));
        let Some(e) = ready.first() else {
            break;
        };
        ensure!(
            e.lamport
                == e.parents
                    .iter()
                    .map(|p| entries[p].lamport)
                    .max()
                    .unwrap_or(0)
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("clock overflow"))?,
            "invalid lamport"
        );
        if e.seq > 1 {
            let previous = slots.get(&(&e.author, e.seq - 1));
            // A sequence gap with no missing ancestry is invalid, not a new genesis.
            ensure!(
                previous.is_some_and(|p| done.contains(*p)),
                "author sequence gap"
            );
            let mut ancestors = e.parents.clone();
            let mut seen = BTreeSet::new();
            while let Some(p) = ancestors.pop() {
                if seen.insert(p.clone()) {
                    ancestors.extend(entries[&p].parents.clone());
                }
            }
            ensure!(
                seen.contains(*previous.unwrap()),
                "noncausal author sequence"
            );
        }
        done.insert(e.digest.clone());
        ordered.push(e.digest.clone());
    }
    Ok((ordered, missing))
}

pub struct PubSub {
    repo: Arc<dyn Repository>,
    author: String,
    writable: bool,
    last_good: Mutex<Option<String>>,
}
impl PubSub {
    pub fn new(repo: Arc<dyn Repository>, author: &str, observe_only: bool) -> Result<Self> {
        let id = author.strip_prefix("replica:").unwrap_or("");
        ensure!(hex(id) && (16..=64).contains(&id.len()), "invalid author");
        Ok(Self {
            repo,
            author: author.into(),
            writable: !observe_only,
            last_good: Mutex::new(None),
        })
    }
    /// Last successfully verified local inventory, never fabricated for an empty/error response.
    pub fn last_good_at(&self) -> Option<String> {
        self.last_good.lock().ok().and_then(|v| v.clone())
    }
    fn unavailable(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "repository unreachable; last-good={}",
            self.last_good_at().as_deref().unwrap_or("never")
        )
    }
    fn snapshot(&self, topic: &str) -> Result<Snapshot> {
        let prefix = topic_prefix(topic)?;
        let (version, keys) = self.repo.list().map_err(|_| self.unavailable())?;
        let mut entries = BTreeMap::new();
        for k in keys.iter().filter(|k| k.starts_with(&prefix)) {
            let bytes = self.repo.read(k).map_err(|_| self.unavailable())?;
            let segment = Segment::from_bytes(&bytes)?;
            let decoded = segment.decode()?;
            let suffix = k.strip_prefix(&prefix).unwrap();
            ensure!(
                suffix == format!("segments/{}", segment.digest)
                    || (decoded.len() == 1 && suffix == decoded[0].digest),
                "object key mismatch"
            );
            for e in decoded {
                ensure!(e.topic == topic, "topic mismatch");
                entries.insert(e.digest.clone(), e);
            }
        }
        let (ordered, missing) = order(&entries)?;
        *self
            .last_good
            .lock()
            .map_err(|_| anyhow::anyhow!("status lock"))? =
            Some(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
        Ok(Snapshot {
            version,
            entries,
            ordered,
            missing,
        })
    }
    pub fn heads(&self, topic: &str) -> Result<Vec<String>> {
        let s = self.snapshot(topic)?;
        Ok(heads(&s.entries))
    }
    pub fn missing_parents(&self, topic: &str) -> Result<BTreeSet<String>> {
        Ok(self.snapshot(topic)?.missing)
    }
    pub fn publish(&self, topic: &str, kind: &str, body: Value) -> Result<String> {
        Ok(self
            .publish_batch(topic, vec![(kind.to_owned(), body)])?
            .remove(0))
    }
    /// One immutable segment for a batch; single publishes use their entry digest key.
    /// Caller must classify bodies as non-secret before batching; sealed data uses its existing path.
    pub fn publish_batch(&self, topic: &str, drafts: Vec<(String, Value)>) -> Result<Vec<String>> {
        ensure!(self.writable, "observe-only repository");
        ensure!(!drafts.is_empty(), "empty batch");
        for _ in 0..16 {
            let mut s = self.snapshot(topic)?;
            ensure!(
                s.missing.is_empty() && s.ordered.len() == s.entries.len(),
                "incomplete topic"
            );
            let mut batch = Vec::new();
            for (kind, body) in &drafts {
                let parents = heads(&s.entries);
                let mut e = Entry {
                    schema: "rbq.chain-entry.v1".into(),
                    topic: topic.into(),
                    author: self.author.clone(),
                    seq: s
                        .entries
                        .values()
                        .filter(|e| e.author == self.author)
                        .map(|e| e.seq)
                        .max()
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("sequence overflow"))?,
                    lamport: parents
                        .iter()
                        .map(|p| s.entries[p].lamport)
                        .max()
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("clock overflow"))?,
                    parents,
                    kind: kind.clone(),
                    at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
                    body: body.clone(),
                    digest: String::new(),
                };
                e.digest = e.identity()?;
                e.verify()?;
                s.entries.insert(e.digest.clone(), e.clone());
                batch.push(e);
            }
            let segment = Segment::encode(&batch)?;
            let key = format!(
                "{}{}",
                topic_prefix(topic)?,
                if batch.len() == 1 {
                    batch[0].digest.clone()
                } else {
                    format!("segments/{}", segment.digest)
                }
            );
            let bytes = segment.bytes()?;
            ensure!(
                bytes.len() <= OBJECT_LIMIT,
                "segment exceeds repository object limit; split batch or use CAS references"
            );
            if self
                .repo
                .append(s.version, &[(key, bytes)])
                .map_err(|_| anyhow::anyhow!("repository append failed"))?
            {
                return Ok(batch.iter().map(|e| e.digest.clone()).collect());
            }
        }
        bail!("repository contention; retry publication")
    }
    /// Validated union, including incomplete entries. Replication wakes local tails.
    pub fn ingest(&self, segment: &Segment) -> Result<()> {
        ensure!(self.writable, "observe-only repository");
        let entries = segment.decode()?;
        let topic = &entries[0].topic;
        let segment = Segment::encode(&entries)?;
        let bytes = segment.bytes()?;
        ensure!(bytes.len() <= OBJECT_LIMIT, "object limit");
        let key = format!("{}segments/{}", topic_prefix(topic)?, segment.digest);
        for _ in 0..16 {
            let mut s = self.snapshot(topic)?;
            if entries.iter().all(|e| s.entries.contains_key(&e.digest)) {
                return Ok(());
            }
            for e in &entries {
                s.entries.insert(e.digest.clone(), e.clone());
            }
            order(&s.entries)?;
            if self
                .repo
                .append(s.version, &[(key.clone(), bytes.clone())])
                .map_err(|_| anyhow::anyhow!("repository append failed"))?
            {
                return Ok(());
            }
        }
        bail!("repository contention; retry ingestion")
    }
    /// JSON+identity interoperability entry point; no new entry identity is introduced.
    pub fn ingest_json(&self, bytes: &[u8]) -> Result<()> {
        ensure!(bytes.len() <= LIMIT, "body limit");
        let entry: Entry =
            serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid JSON entry"))?;
        self.ingest(&Segment::encode(&[entry])?)
    }
    pub fn subscribe(self: &Arc<Self>, topic: &str, since: Option<Cursor>) -> Result<Subscription> {
        topic_prefix(topic)?;
        let cursor = since.unwrap_or_else(|| Cursor {
            topic: topic.into(),
            delivered: BTreeSet::new(),
        });
        ensure!(cursor.topic == topic, "cursor topic mismatch");
        let s = self.snapshot(topic)?;
        for id in &cursor.delivered {
            let e = s
                .entries
                .get(id)
                .ok_or_else(|| anyhow::anyhow!("cursor history unavailable"))?;
            ensure!(
                e.parents.iter().all(|p| cursor.delivered.contains(p)),
                "noncausal cursor"
            );
        }
        Ok(Subscription {
            bus: self.clone(),
            cursor,
        })
    }
}
fn heads(entries: &BTreeMap<String, Entry>) -> Vec<String> {
    let parents: BTreeSet<_> = entries.values().flat_map(|e| e.parents.iter()).collect();
    entries
        .keys()
        .filter(|k| !parents.contains(k))
        .cloned()
        .collect()
}
/// A blocking local stream. Persist cursor after processing to resume; delivery itself
/// advances the cursor, so transactional application side effects remain caller-owned.
pub struct Subscription {
    bus: Arc<PubSub>,
    cursor: Cursor,
}
impl Subscription {
    pub fn cursor(&self) -> Cursor {
        self.cursor.clone()
    }
    pub fn next_timeout(&mut self, timeout: Duration) -> Result<Option<Entry>> {
        let start = Instant::now();
        loop {
            let s = self.bus.snapshot(&self.cursor.topic)?;
            if let Some(id) = s
                .ordered
                .iter()
                .find(|id| !self.cursor.delivered.contains(*id))
            {
                self.cursor.delivered.insert(id.clone());
                return Ok(Some(s.entries[id].clone()));
            }
            let Some(left) = timeout.checked_sub(start.elapsed()) else {
                return Ok(None);
            };
            if left.is_zero() {
                return Ok(None);
            }
            self.bus
                .repo
                .wait(s.version, left)
                .map_err(|_| self.bus.unavailable())?;
        }
    }
}

/// Measured representation sizes, excluding envelope and repository keys.
pub fn sizes(entries: &[Entry]) -> Result<Value> {
    let value = serde_json::to_value(entries)?;
    let binary = cbor(&value)?;
    Ok(
        json!({"entries":entries.len(),"json":canonical(&value)?.len(),"cbor":binary.len(),"cbor_zstd":zstd::stream::encode_all(binary.as_slice(),3)?.len()}),
    )
}
#[cfg(test)]
mod tests;
