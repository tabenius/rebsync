use crate::{Entry, Error, MAX_BYTES, Result, cbor, hash};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encoding {
    Identity,
    Zstd,
    Gzip,
}
/// Explicit representation metadata; SHA-256 covers uncompressed CBOR-seq bytes.
/// Each entry's independent identity remains canonical unsigned JSON.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub schema: String,
    pub media_type: String,
    pub encoding: Encoding,
    pub uncompressed_size: u64,
    pub sha256: String,
    pub count: u64,
    pub data: Vec<u8>,
}
impl std::fmt::Debug for Pack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pack { contents: [REDACTED] }")
    }
}
impl Pack {
    /// Pack only public/appropriately classified entries. Callers must never mix
    /// secrets and attacker-controlled material in a shared compression context.
    /// Entries are sorted/deduplicated by digest to make set packing reproducible.
    pub fn encode(entries: &[Entry], preferred: Encoding) -> Result<Self> {
        let mut sorted: Vec<_> = entries.iter().collect();
        sorted.sort_by_key(|e| &e.digest);
        sorted.dedup_by_key(|e| &e.digest);
        let mut bytes = Vec::new();
        for entry in &sorted {
            let encoded = entry.to_cbor()?;
            if bytes
                .len()
                .checked_add(encoded.len())
                .is_none_or(|n| n > MAX_BYTES)
            {
                return Err(Error::TooLarge);
            }
            bytes.extend(encoded);
        }
        let mut encoding = if bytes.len() < 256 {
            Encoding::Identity
        } else {
            preferred
        };
        let mut data = match encoding {
            Encoding::Identity => bytes.clone(),
            Encoding::Zstd => {
                zstd::stream::encode_all(bytes.as_slice(), 3).map_err(|_| Error::Compression)?
            }
            Encoding::Gzip => {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(&bytes).map_err(|_| Error::Compression)?;
                encoder.finish().map_err(|_| Error::Compression)?
            }
        };
        if data.len() >= bytes.len() {
            encoding = Encoding::Identity;
            data = bytes.clone();
        }
        Ok(Self {
            schema: "rbq.chain-pack.v1".into(),
            media_type: "application/cbor-seq".into(),
            encoding,
            uncompressed_size: bytes.len() as u64,
            sha256: hash(&bytes),
            count: sorted.len() as u64,
            data,
        })
    }
    /// Caller frame budget and 64 MiB ceiling both apply, including decompression.
    pub fn decode(&self, budget: usize) -> Result<Vec<Entry>> {
        let limit = budget.min(MAX_BYTES);
        if self.data.len() > MAX_BYTES || self.uncompressed_size > limit as u64 {
            return Err(Error::TooLarge);
        }
        if self.schema != "rbq.chain-pack.v1" || self.media_type != "application/cbor-seq" {
            return Err(Error::MetadataMismatch);
        }
        let reader: Box<dyn Read + '_> = match self.encoding {
            Encoding::Identity => Box::new(self.data.as_slice()),
            Encoding::Zstd => {
                let mut d = zstd::stream::read::Decoder::new(self.data.as_slice())
                    .map_err(|_| Error::Compression)?;
                d.window_log_max(23).map_err(|_| Error::Compression)?;
                Box::new(d)
            }
            Encoding::Gzip => Box::new(flate2::read::MultiGzDecoder::new(self.data.as_slice())),
        };
        let mut bytes = Vec::new();
        reader
            .take(self.uncompressed_size + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Compression)?;
        if bytes.len() as u64 != self.uncompressed_size || hash(&bytes) != self.sha256 {
            return Err(Error::MetadataMismatch);
        }
        let mut entries = Vec::new();
        let mut remaining = bytes.as_slice();
        while !remaining.is_empty() {
            let (entry, used) = cbor::decode_prefix(remaining)?;
            if entries
                .last()
                .is_some_and(|e: &Entry| e.digest >= entry.digest)
            {
                return Err(Error::NonCanonical);
            }
            entries.push(entry);
            remaining = &remaining[used..];
        }
        if entries.len() as u64 != self.count {
            return Err(Error::MetadataMismatch);
        }
        Ok(entries)
    }
}
