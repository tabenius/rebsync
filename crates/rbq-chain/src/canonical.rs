use crate::{Error, MAX_BYTES, MAX_DEPTH, Result, secret};
use serde_json::Value;
use std::fmt::Write;

/// Python json.dumps(sort_keys=True, separators=(",", ":")), ensure_ascii=True.
/// Restricted to signed i64 / unsigned u64 integers, no floats. Reject bearer material.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>> {
    let mut out = String::new();
    write_value(value, 0, &mut out)?;
    Ok(out.into_bytes())
}
fn string(s: &str, out: &mut String) -> Result<()> {
    if secret(s) {
        return Err(Error::SecretMaterial);
    }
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
                    write!(out, "\\u{u:04x}").map_err(|_| Error::InvalidJson)?;
                }
            }
        }
        if out.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
    }
    out.push('"');
    Ok(())
}
fn write_value(v: &Value, depth: usize, out: &mut String) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if !n.is_i64() && !n.is_u64() {
                return Err(Error::InvalidJson);
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => string(s, out)?,
        Value::Array(a) => {
            out.push('[');
            for (i, v) in a.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_value(v, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort(); // UTF-8 lexical order is Unicode scalar/code-point order.
            for (i, k) in keys.into_iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                string(k, out)?;
                out.push(':');
                write_value(&m[k], depth + 1, out)?;
            }
            out.push('}');
        }
    }
    if out.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(())
}
