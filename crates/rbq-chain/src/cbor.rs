//! Deliberately small RFC 8949 core-deterministic subset; no generic CBOR extensions.
use crate::{Entry, Error, MAX_BYTES, MAX_DEPTH, Result, hex};
use serde_json::{Map, Value};

#[derive(Clone, Copy, PartialEq)]
enum Position {
    Root,
    Normal,
    Digest,
    Parents,
}
fn child(p: Position, key: &str) -> Position {
    match (p, key) {
        (Position::Root, "digest") => Position::Digest,
        (Position::Root, "parents") => Position::Parents,
        _ => Position::Normal,
    }
}
fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let base = major << 5;
    if n < 24 {
        out.push(base | n as u8);
    } else if n <= u8::MAX as u64 {
        out.extend([base | 24, n as u8]);
    } else if n <= u16::MAX as u64 {
        out.push(base | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n <= u32::MAX as u64 {
        out.push(base | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend(n.to_be_bytes());
    }
}
fn encode(v: &Value, p: Position, out: &mut Vec<u8>) -> Result<()> {
    match v {
        Value::Null => out.push(0xf6),
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                head(0, u, out);
            } else if let Some(i) = n.as_i64() {
                head(1, (-1i128 - i as i128) as u64, out);
            } else {
                return Err(Error::InvalidCbor);
            }
        }
        Value::String(s) if p == Position::Digest => {
            head(2, 32, out);
            for i in (0..64).step_by(2) {
                out.push(u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| Error::InvalidCbor)?);
            }
        }
        Value::String(s) => {
            head(3, s.len() as u64, out);
            out.extend(s.as_bytes());
        }
        Value::Array(a) => {
            head(4, a.len() as u64, out);
            let item = if p == Position::Parents {
                Position::Digest
            } else {
                Position::Normal
            };
            for v in a {
                encode(v, item, out)?;
            }
        }
        Value::Object(m) => {
            let mut keys = Vec::new();
            for k in m.keys() {
                let mut b = Vec::new();
                head(3, k.len() as u64, &mut b);
                b.extend(k.as_bytes());
                keys.push((b, k));
            }
            keys.sort_by(|a, b| a.0.cmp(&b.0));
            head(5, keys.len() as u64, out);
            for (b, k) in keys {
                out.extend(b);
                encode(&m[k], child(p, k), out)?;
            }
        }
    }
    if out.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(())
}
pub(crate) fn encode_entry(e: &Entry) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode(
        &serde_json::to_value(e).map_err(|_| Error::InvalidEntry)?,
        Position::Root,
        &mut out,
    )?;
    Ok(out)
}
struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}
impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(n).ok_or(Error::InvalidCbor)?;
        let s = self.input.get(self.offset..end).ok_or(Error::InvalidCbor)?;
        self.offset = end;
        Ok(s)
    }
    fn value(&mut self, p: Position, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let b = self.take(1)?[0];
        let major = b >> 5;
        let ai = b & 31;
        if major == 7 {
            return match b {
                0xf4 => Ok(Value::Bool(false)),
                0xf5 => Ok(Value::Bool(true)),
                0xf6 => Ok(Value::Null),
                _ => Err(Error::InvalidCbor),
            };
        }
        let n =
            match ai {
                0..=23 => ai as u64,
                24 => self.take(1)?[0] as u64,
                25 => u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Error::InvalidCbor)?)
                    as u64,
                26 => u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::InvalidCbor)?)
                    as u64,
                27 => u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Error::InvalidCbor)?),
                _ => return Err(Error::InvalidCbor),
            };
        match major {
            0 => Ok(Value::from(n)),
            1 => {
                if n > i64::MAX as u64 {
                    return Err(Error::InvalidCbor);
                }
                Ok(Value::from(-1 - n as i64))
            }
            2 if p == Position::Digest && n == 32 => Ok(Value::String(hex(self.take(32)?))),
            3 => {
                let size = usize::try_from(n).map_err(|_| Error::TooLarge)?;
                Ok(Value::String(
                    std::str::from_utf8(self.take(size)?)
                        .map_err(|_| Error::InvalidCbor)?
                        .to_owned(),
                ))
            }
            4 => {
                if n > (self.input.len() - self.offset) as u64 {
                    return Err(Error::InvalidCbor);
                }
                let mut a = Vec::new();
                let item = if p == Position::Parents {
                    Position::Digest
                } else {
                    Position::Normal
                };
                for _ in 0..n {
                    a.push(self.value(item, depth + 1)?);
                }
                Ok(Value::Array(a))
            }
            5 => {
                if n > ((self.input.len() - self.offset) / 2) as u64 {
                    return Err(Error::InvalidCbor);
                }
                let mut map = Map::new();
                for _ in 0..n {
                    let Value::String(k) = self.value(Position::Normal, depth + 1)? else {
                        return Err(Error::InvalidCbor);
                    };
                    let v = self.value(child(p, &k), depth + 1)?;
                    if map.insert(k, v).is_some() {
                        return Err(Error::InvalidCbor);
                    }
                }
                Ok(Value::Object(map))
            }
            _ => Err(Error::InvalidCbor),
        }
    }
}
pub(crate) fn decode_prefix(bytes: &[u8]) -> Result<(Entry, usize)> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    let mut decoder = Decoder {
        input: bytes,
        offset: 0,
    };
    let value = decoder.value(Position::Root, 0)?;
    let e: Entry = serde_json::from_value(value).map_err(|_| Error::InvalidEntry)?;
    e.verify()?;
    if encode_entry(&e)? != bytes[..decoder.offset] {
        return Err(Error::NonCanonical);
    }
    Ok((e, decoder.offset))
}
pub(crate) fn decode_entry(bytes: &[u8]) -> Result<Entry> {
    let (entry, n) = decode_prefix(bytes)?;
    if n != bytes.len() {
        return Err(Error::NonCanonical);
    }
    Ok(entry)
}
