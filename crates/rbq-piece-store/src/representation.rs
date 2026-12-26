//! Deterministic CBOR for new logical JSON records. Never reserialize legacy
//! bindings, sealed envelopes or arbitrary draft/attachment bytes for identity.
use crate::{Error, Result};
use ciborium::value::Value as Cbor;
use serde_json::Value;
const LIMIT: usize = rebsync_core::rbq_contract::MAX_OBJECT_BYTES;

fn cbor(value: &Value, depth: usize) -> Result<Cbor> {
    if depth > 64 {
        return Err(Error::Invalid);
    }
    Ok(match value {
        Value::Null => Cbor::Null,
        Value::Bool(v) => Cbor::Bool(*v),
        Value::String(v) => Cbor::Text(v.clone()),
        Value::Number(v) => Cbor::Integer(if let Some(n) = v.as_u64() {
            n.into()
        } else if let Some(n) = v.as_i64() {
            n.into()
        } else {
            return Err(Error::Invalid);
        }),
        Value::Array(values) => Cbor::Array(
            values
                .iter()
                .map(|v| cbor(v, depth + 1))
                .collect::<Result<_>>()?,
        ),
        Value::Object(values) => {
            let mut fields = Vec::new();
            for (key, value) in values {
                let mut encoded = Vec::new();
                ciborium::ser::into_writer(key, &mut encoded).map_err(|_| Error::Invalid)?;
                fields.push((encoded, Cbor::Text(key.clone()), cbor(value, depth + 1)?));
            }
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            Cbor::Map(fields.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
    })
}
/// nostoi-v1 JSON: sorted text keys, ASCII escaping, no floats, 64-bit ints.
pub fn canonical_json(value: &Value) -> Result<Vec<u8>> {
    cbor(value, 0)?;
    // serde_json's default map is a BTreeMap. Ensure order even if a sibling
    // enables preserve_order through Cargo feature unification.
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut pairs: Vec<_> = m.iter().collect();
                pairs.sort_by(|a, b| a.0.cmp(b.0));
                Value::Object(
                    pairs
                        .into_iter()
                        .map(|(k, v)| (k.clone(), sorted(v)))
                        .collect(),
                )
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            _ => v.clone(),
        }
    }
    let json = serde_json::to_string(&sorted(value)).map_err(|_| Error::Invalid)?;
    let mut out = String::new();
    use std::fmt::Write;
    for c in json.chars() {
        if c >= '\u{7f}' {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(&mut out, "\\u{unit:04x}").map_err(|_| Error::Invalid)?;
            }
        } else {
            out.push(c);
        }
    }
    if out.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    Ok(out.into_bytes())
}
/// RFC 8949 core deterministic encoding, text keys, no floats/tags/bytes.
/// Digests remain text; schema-specific byte-string compaction is optional.
pub fn encode_cbor(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(&cbor(value, 0)?, &mut out).map_err(|_| Error::Invalid)?;
    if out.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    Ok(out)
}
pub fn decode_cbor(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    let value: Value = ciborium::de::from_reader(bytes).map_err(|_| Error::Invalid)?;
    // Reject duplicate keys, alternate integer widths, tags, indefinite lengths,
    // trailing data and non-deterministic map ordering by exact round-trip.
    if encode_cbor(&value)? != bytes {
        return Err(Error::Invalid);
    }
    canonical_json(&value)?;
    Ok(value)
}

/// HTTP Content-Encoding adapter helpers. Compression never crosses objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    Identity,
    Zstd,
    Gzip,
}
/// Returns the actual selected encoding: small/incompressible input stays raw.
pub fn compress(bytes: &[u8], preferred: Encoding) -> Result<(Encoding, Vec<u8>)> {
    use std::io::Write;
    if bytes.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    if bytes.len() < 256 || preferred == Encoding::Identity {
        return Ok((Encoding::Identity, bytes.to_vec()));
    }
    let encoded = match preferred {
        Encoding::Identity => unreachable!(),
        Encoding::Zstd => zstd::stream::encode_all(bytes, 3).map_err(|_| Error::Invalid)?,
        Encoding::Gzip => {
            let mut writer =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            writer.write_all(bytes).map_err(|_| Error::Invalid)?;
            writer.finish().map_err(|_| Error::Invalid)?
        }
    };
    if encoded.len() * 100 <= bytes.len() * 95 {
        Ok((preferred, encoded))
    } else {
        Ok((Encoding::Identity, bytes.to_vec()))
    }
}
/// Bounded logical object/frame decoding; no body above 256 KiB is returned.
/// Large bodies travel as core blob recipes, each chunk respecting this limit.
pub fn decompress(bytes: &[u8], encoding: Encoding) -> Result<Vec<u8>> {
    use std::io::Read;
    if bytes.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    let reader: Box<dyn Read + '_> = match encoding {
        Encoding::Identity => Box::new(bytes),
        Encoding::Gzip => Box::new(flate2::read::MultiGzDecoder::new(bytes)),
        Encoding::Zstd => {
            let mut decoder =
                zstd::stream::read::Decoder::new(bytes).map_err(|_| Error::Corrupt)?;
            decoder.window_log_max(23).map_err(|_| Error::Corrupt)?;
            Box::new(decoder)
        }
    };
    let mut output = Vec::new();
    reader
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut output)
        .map_err(|_| Error::Corrupt)?;
    if output.len() > LIMIT {
        return Err(Error::TooLarge);
    }
    Ok(output)
}
