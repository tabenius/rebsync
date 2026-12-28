use anyhow::{Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Nostoi-v1, including Python ensure_ascii escaping (not RFC 8785).
pub fn canonical(value: &Value) -> Result<Vec<u8>> {
    Ok(rbq_chain::canonical_json(value)?)
}

/// RFC 8949 core deterministic order: lexical order of encoded keys.
pub fn cbor(v: &Value) -> Result<Vec<u8>> {
    fn convert(v: &Value) -> ciborium::Value {
        use ciborium::Value as C;
        match v {
            Value::Null => C::Null,
            Value::Bool(b) => C::Bool(*b),
            Value::String(s) => C::Text(s.clone()),
            Value::Number(n) => C::Integer(if let Some(i) = n.as_i64() {
                i.into()
            } else {
                n.as_u64().unwrap().into()
            }),
            Value::Array(a) => C::Array(a.iter().map(convert).collect()),
            Value::Object(m) => {
                let mut pairs: Vec<_> = m
                    .iter()
                    .map(|(k, v)| (C::Text(k.clone()), convert(v)))
                    .collect();
                pairs.sort_by_cached_key(|(k, _)| {
                    let mut b = Vec::new();
                    ciborium::into_writer(k, &mut b).unwrap();
                    b
                });
                C::Map(pairs)
            }
        }
    }
    canonical(v)?;
    let mut out = Vec::new();
    ciborium::into_writer(&convert(v), &mut out)?;
    Ok(out)
}
pub fn decode(bytes: &[u8]) -> Result<Value> {
    let value: Value = ciborium::from_reader(bytes).map_err(|_| anyhow::anyhow!("invalid CBOR"))?;
    ensure!(cbor(&value)? == bytes, "noncanonical CBOR");
    Ok(value)
}
