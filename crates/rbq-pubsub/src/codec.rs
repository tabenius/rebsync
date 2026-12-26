use anyhow::{Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Nostoi-v1, including Python ensure_ascii escaping (not RFC 8785).
pub fn canonical(value: &Value) -> Result<Vec<u8>> {
    fn write(v: &Value, out: &mut String, depth: usize) -> Result<()> {
        ensure!(depth <= 64, "JSON nesting limit");
        match v {
            Value::String(s) => {
                out.push('"');
                for c in s.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        '\u{8}' => out.push_str("\\b"),
                        '\u{c}' => out.push_str("\\f"),
                        '\n' => out.push_str("\\n"),
                        '\r' => out.push_str("\\r"),
                        '\t' => out.push_str("\\t"),
                        ' '..='~' => out.push(c),
                        _ => {
                            for u in c.encode_utf16(&mut [0; 2]) {
                                out.push_str(&format!("\\u{u:04x}"));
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
                    write(v, out, depth + 1)?;
                }
                out.push(']');
            }
            Value::Object(m) => {
                out.push('{');
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(&Value::String((*k).clone()), out, depth + 1)?;
                    out.push(':');
                    write(&m[*k], out, depth + 1)?;
                }
                out.push('}');
            }
            Value::Number(n) => {
                ensure!(n.is_i64() || n.is_u64(), "integer required");
                out.push_str(&n.to_string());
            }
            _ => out.push_str(&v.to_string()),
        }
        Ok(())
    }
    let mut s = String::new();
    write(value, &mut s, 0)?;
    Ok(s.into_bytes())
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
