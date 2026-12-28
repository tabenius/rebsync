//! Deterministic CBOR for the restricted JSON model; strict decode/re-encode.
//! No float, tag, indefinite length or byte-string extension is accepted.
use crate::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::io::{Read, Write};

fn argument(out: &mut Vec<u8>, major: u8, n: u64) {
    match n {
        0..=23 => out.push(major << 5 | n as u8),
        24..=255 => out.extend([major << 5 | 24, n as u8]),
        256..=65535 => {
            out.push(major << 5 | 25);
            out.extend((n as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            out.push(major << 5 | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(major << 5 | 27);
            out.extend(n.to_be_bytes());
        }
    }
}
pub fn cbor_encode(value: &Value) -> Result<Vec<u8>> {
    fn encode(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
        ensure!(depth <= 64, Failure::Protocol);
        match value {
            Value::Null => out.push(0xf6),
            Value::Bool(v) => out.push(if *v { 0xf5 } else { 0xf4 }),
            Value::Number(v) => {
                if let Some(n) = v.as_u64() {
                    argument(out, 0, n);
                } else if let Some(n) = v.as_i64() {
                    argument(out, 1, (-1i128 - n as i128) as u64);
                } else {
                    bail!(Failure::Protocol);
                }
            }
            Value::String(v) => {
                argument(out, 3, v.len() as u64);
                out.extend(v.as_bytes());
            }
            Value::Array(v) => {
                argument(out, 4, v.len() as u64);
                for x in v {
                    encode(x, out, depth + 1)?;
                }
            }
            Value::Object(v) => {
                argument(out, 5, v.len() as u64);
                let mut entries = Vec::new();
                for (k, v) in v {
                    let mut encoded = Vec::new();
                    encode(&Value::String(k.clone()), &mut encoded, depth + 1)?;
                    entries.push((encoded, v));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (k, v) in entries {
                    out.extend(k);
                    encode(v, out, depth + 1)?;
                }
            }
        }
        ensure!(out.len() <= MAX_PACK_BYTES, Failure::Protocol);
        Ok(())
    }
    let mut out = Vec::new();
    encode(value, &mut out, 0)?;
    Ok(out)
}
pub fn cbor_decode(bytes: &[u8]) -> Result<Value> {
    ensure!(bytes.len() <= MAX_PACK_BYTES, Failure::Protocol);
    fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        ensure!(n <= input.len(), Failure::Protocol);
        let (head, tail) = input.split_at(n);
        *input = tail;
        Ok(head)
    }
    fn decode(input: &mut &[u8], depth: usize) -> Result<Value> {
        ensure!(depth <= 64, Failure::Protocol);
        let first = take(input, 1)?[0];
        if first == 0xf4 {
            return Ok(Value::Bool(false));
        }
        if first == 0xf5 {
            return Ok(Value::Bool(true));
        }
        if first == 0xf6 {
            return Ok(Value::Null);
        }
        let n = match first & 31 {
            n @ 0..=23 => n as u64,
            n @ 24..=27 => {
                let mut value = 0u64;
                for b in take(input, 1 << (n - 24))? {
                    value = (value << 8) | *b as u64;
                }
                value
            }
            _ => bail!(Failure::Protocol),
        };
        Ok(match first >> 5 {
            0 => Value::from(n),
            1 => {
                ensure!(n <= i64::MAX as u64, Failure::Protocol);
                Value::from(-1 - n as i64)
            }
            3 => {
                ensure!(n <= input.len() as u64, Failure::Protocol);
                Value::String(
                    std::str::from_utf8(take(input, n as usize)?)
                        .map_err(|_| Failure::Protocol)?
                        .into(),
                )
            }
            4 => {
                ensure!(n <= input.len() as u64, Failure::Protocol);
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(decode(input, depth + 1)?);
                }
                Value::Array(v)
            }
            5 => {
                ensure!(n <= input.len() as u64 / 2, Failure::Protocol);
                let mut v = serde_json::Map::new();
                for _ in 0..n {
                    let Value::String(k) = decode(input, depth + 1)? else {
                        bail!(Failure::Protocol)
                    };
                    ensure!(!v.contains_key(&k), Failure::Protocol);
                    v.insert(k, decode(input, depth + 1)?);
                }
                Value::Object(v)
            }
            _ => bail!(Failure::Protocol),
        })
    }
    let mut input = bytes;
    let value = decode(&mut input, 0)?;
    ensure!(
        input.is_empty() && cbor_encode(&value)? == bytes,
        Failure::Protocol
    );
    Ok(value)
}

/// The host must authorize the entire object/batch as a non-secret compression
/// context. Default HTTP policy disables compression and batching. Sealed
/// templates must remain on their dedicated path, never use this opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionPolicy {
    Disabled,
    PublicData,
}

pub fn compress(bytes: &[u8], encoding: &str) -> Result<Vec<u8>> {
    match encoding {
        "identity" => Ok(bytes.to_vec()),
        "zstd" => zstd::stream::encode_all(bytes, 3).map_err(|_| Failure::Protocol.into()),
        "gzip" => {
            let mut writer =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            writer.write_all(bytes).map_err(|_| Failure::Protocol)?;
            writer.finish().map_err(|_| Failure::Protocol.into())
        }
        _ => bail!(Failure::Protocol),
    }
}
pub fn decompress(bytes: &[u8], encoding: &str, max: usize) -> Result<Vec<u8>> {
    let reader: Box<dyn Read + '_> = match encoding {
        "identity" => Box::new(bytes),
        "zstd" => {
            let mut decoder =
                zstd::stream::read::Decoder::new(bytes).map_err(|_| Failure::Protocol)?;
            decoder.window_log_max(23).map_err(|_| Failure::Protocol)?;
            Box::new(decoder)
        }
        "gzip" => Box::new(flate2::read::MultiGzDecoder::new(bytes)),
        _ => bail!(Failure::Protocol),
    };
    rebsync_core::wire::read_bounded(reader, max as u64)
        .map_err(|_| Failure::Protocol)?
        .ok_or_else(|| Failure::Protocol.into())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pack {
    schema: String,
    objects: Vec<PackedObject>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackedObject {
    key: String,
    sha256: String,
    data: String,
}

pub fn pack_value(objects: &[Object]) -> Result<Value> {
    ensure!(!objects.is_empty() && objects.len() <= 8, Failure::Protocol);
    let mut packed = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for o in objects {
        key(&o.key)?;
        ensure!(
            o.bytes.len() <= MAX_OBJECT_BYTES && seen.insert(&o.key),
            Failure::Protocol
        );
        packed.push(PackedObject {
            key: o.key.clone(),
            sha256: sha256_hex(&o.bytes),
            data: STANDARD.encode(&o.bytes),
        });
    }
    serde_json::to_value(Pack {
        schema: PACK_CAPABILITY.into(),
        objects: packed,
    })
    .map_err(|_| Failure::Protocol.into())
}
pub fn unpack(value: Value) -> Result<Vec<Object>> {
    let pack: Pack = serde_json::from_value(value).map_err(|_| Failure::Protocol)?;
    ensure!(
        pack.schema == PACK_CAPABILITY && !pack.objects.is_empty() && pack.objects.len() <= 8,
        Failure::Protocol
    );
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for o in pack.objects {
        key(&o.key)?;
        ensure!(
            seen.insert(o.key.clone()) && digest_valid(&o.sha256),
            Failure::Protocol
        );
        let bytes = STANDARD.decode(&o.data).map_err(|_| Failure::Protocol)?;
        ensure!(
            bytes.len() <= MAX_OBJECT_BYTES
                && sha256_hex(&bytes) == o.sha256
                && STANDARD.encode(&bytes) == o.data,
            Failure::Integrity
        );
        result.push(Object { key: o.key, bytes });
    }
    Ok(result)
}
