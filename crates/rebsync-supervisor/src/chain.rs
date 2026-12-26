//! Temporary frozen chain adapter. TODO(WS4): replace with rbq-chain.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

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
    fn write(v: &Value, out: &mut String) -> Result<()> {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                if !n.is_i64() && !n.is_u64() {
                    return Err(Error::InvalidEntry);
                }
                out.push_str(&n.to_string());
            }
            Value::String(s) => {
                out.push('"');
                for c in s.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        '\u{8}' => out.push_str("\\b"),
                        '\u{c}' => out.push_str("\\f"),
                        ' '..='~' => out.push(c),
                        _ => {
                            for unit in c.encode_utf16(&mut [0; 2]) {
                                out.push_str(&format!("\\u{unit:04x}"));
                            }
                        }
                    }
                }
                out.push('"');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(v, out)?;
                }
                out.push(']');
            }
            Value::Object(m) => {
                out.push('{');
                for (i, (k, v)) in m.iter().collect::<BTreeMap<_, _>>().iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(&Value::String((*k).clone()), out)?;
                    out.push(':');
                    write(v, out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
    let mut out = String::new();
    write(value, &mut out)?;
    Ok(out.into_bytes())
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
        let author = self
            .author
            .strip_prefix("replica:")
            .ok_or(Error::InvalidEntry)?;
        let at = chrono::DateTime::parse_from_rfc3339(&self.at).map_err(|_| Error::InvalidEntry)?;
        if self.schema != "rbq.chain-entry.v1"
            || !valid_topic(&self.topic)
            || !(16..=64).contains(&author.len())
            || !hex(author, author.len())
            || self.seq == 0
            || self.lamport == 0
            || at.offset().local_minus_utc() != 0
            || !self.at.ends_with('Z')
            || !hex(&self.digest, 64)
            || !self.kind.contains('.')
            || self.kind.split('.').any(|p| {
                p.is_empty()
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || self.parents.iter().any(|p| !hex(p, 64))
            || self
                .parents
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.parents.len()
        {
            return Err(Error::InvalidEntry);
        }
        let mut v = self.value();
        v.as_object_mut().unwrap().remove("digest");
        if hash(&canonical(&v)?) != self.digest {
            return Err(Error::DigestMismatch);
        }
        Ok(())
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
/// Dot escape is reversible: validated topic components contain no dots.
pub fn topic_key(topic: &str) -> String {
    topic.replace([':', '/'], ".")
}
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
