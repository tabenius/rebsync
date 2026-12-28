//! Supervisor wire adapter for the shared chain validator.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// nostoi-v1 uses Python ensure_ascii=True, including DEL and surrogate pairs.
pub fn canonical(value: &Value) -> Result<Vec<u8>> {
    rbq_chain::canonical_json(value).map_err(|e| {
        if e == rbq_chain::Error::SecretMaterial {
            Error::SecretMaterial
        } else {
            Error::InvalidEntry
        }
    })
}
#[derive(Clone, Serialize, Deserialize)]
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
    pub body: serde_json::Map<String, Value>,
    pub digest: String,
}
impl Entry {
    pub fn value(&self) -> Value {
        serde_json::to_value(self).expect("entry serializes")
    }
    pub fn verify(&self) -> Result<()> {
        let entry: rbq_chain::Entry =
            serde_json::from_value(self.value()).map_err(|_| Error::InvalidEntry)?;
        entry.verify().map_err(|e| {
            if e == rbq_chain::Error::SecretMaterial {
                Error::SecretMaterial
            } else if e == rbq_chain::Error::DigestMismatch {
                Error::DigestMismatch
            } else {
                Error::InvalidEntry
            }
        })
    }
    pub fn verify_parents(&self, entries: &[Entry]) -> Result<()> {
        self.verify()?;
        let mut clock = 0;
        for p in &self.parents {
            let parent = entries
                .iter()
                .find(|e| e.digest == *p && e.topic == self.topic)
                .ok_or(Error::MissingParent)?;
            clock = clock.max(parent.lamport);
        }
        if clock.checked_add(1) != Some(self.lamport) {
            return Err(Error::InvalidEntry);
        }
        let previous = entries
            .iter()
            .filter(|e| e.topic == self.topic && e.author == self.author)
            .max_by_key(|e| e.seq);
        if previous.map_or(Some(1), |p| p.seq.checked_add(1)) != Some(self.seq) {
            return Err(Error::SequenceConflict);
        }
        if let Some(previous) = previous {
            let mut pending = self.parents.clone();
            let mut seen = std::collections::BTreeSet::new();
            while let Some(d) = pending.pop() {
                if seen.insert(d.clone()) {
                    let e = entries
                        .iter()
                        .find(|e| e.digest == d)
                        .ok_or(Error::MissingParent)?;
                    pending.extend(e.parents.clone());
                }
            }
            if !seen.contains(&previous.digest) {
                return Err(Error::SequenceConflict);
            }
        }
        Ok(())
    }
}
pub fn valid_topic(topic: &str) -> bool {
    let Some((id, channel)) = topic.split_once('/') else {
        return false;
    };
    let Some(id) = id
        .strip_prefix("piece:")
        .or_else(|| id.strip_prefix("room:"))
    else {
        return false;
    };
    (1..=128).contains(&id.len())
        && hex(id, id.len())
        && !channel.is_empty()
        && channel.len() <= 64
        && channel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub use rbq_chain::topic_key;
pub fn entry_key(entry: &Entry) -> String {
    format!("chain/{}/{}", topic_key(&entry.topic), entry.digest)
}

/// RFC 8949 core deterministic order: bytewise lexical order of encoded keys.
pub fn cbor(value: &Value) -> Result<Vec<u8>> {
    fn convert(v: &Value) -> Result<ciborium::Value> {
        use ciborium::Value as C;
        Ok(match v {
            Value::Null => C::Null,
            Value::Bool(b) => C::Bool(*b),
            Value::String(s) => C::Text(s.clone()),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    C::Integer(i.into())
                } else {
                    C::Integer(n.as_u64().ok_or(Error::InvalidEntry)?.into())
                }
            }
            Value::Array(a) => C::Array(a.iter().map(convert).collect::<Result<_>>()?),
            Value::Object(m) => {
                let mut entries = Vec::new();
                for (k, v) in m {
                    let key = C::Text(k.clone());
                    let mut b = Vec::new();
                    ciborium::into_writer(&key, &mut b).map_err(|_| Error::Encoding)?;
                    entries.push((b, key, convert(v)?));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                C::Map(entries.into_iter().map(|(_, k, v)| (k, v)).collect())
            }
        })
    }
    let mut out = Vec::new();
    ciborium::into_writer(&convert(value)?, &mut out).map_err(|_| Error::Encoding)?;
    Ok(out)
}
pub fn decode_cbor(bytes: &[u8]) -> Result<Value> {
    let v: Value = ciborium::from_reader(bytes).map_err(|_| Error::Encoding)?;
    if cbor(&v)? != bytes {
        return Err(Error::Encoding);
    }
    Ok(v)
}
