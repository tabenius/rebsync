//! Portable fixed-size reconstruction recipes over the immutable CAS.
//! The caller owns root publication, authorization, retention and durability.
use crate::cas::{Cas, ChunkRef, MAX_CHUNK_BYTES};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;

pub const MAX_RECIPE_CHUNKS: usize = 262_144;
pub const MAX_RECIPE_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobRecipe {
    pub schema: String,
    pub domain: String,
    pub sha256: String,
    pub size: u64,
    pub chunk_bytes: u64,
    pub chunks: Vec<ChunkRef>,
}

impl BlobRecipe {
    /// Structural checks are not proof that referenced bytes exist.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.schema == "rbq.blob-recipe.v1", "unknown recipe schema");
        // Use the S1 parser for domain and digest validation, even for empty blobs.
        ChunkRef::new(&self.domain, &self.sha256, 1)?;
        ensure!(
            (1..=MAX_CHUNK_BYTES).contains(&self.chunk_bytes),
            "invalid fixed chunk size"
        );
        ensure!(self.chunks.len() <= MAX_RECIPE_CHUNKS, "too many chunks");
        let count = self.size.div_ceil(self.chunk_bytes);
        ensure!(count == self.chunks.len() as u64, "incorrect chunk count");
        let mut remaining = self.size;
        for chunk in &self.chunks {
            ensure!(chunk.domain() == self.domain, "cross-domain recipe");
            let expected = remaining.min(self.chunk_bytes);
            ensure!(chunk.size() == expected, "noncanonical fixed chunk size");
            remaining -= expected;
        }
        ensure!(remaining == 0, "incomplete recipe");
        if self.size == 0 {
            ensure!(
                self.sha256 == format!("{:x}", Sha256::digest([])),
                "incorrect empty blob digest"
            );
        }
        Ok(())
    }

    /// The JSON encoding is transport, not canonical identity.
    /// All numeric values in the digest preimage are unsigned big endian u64.
    pub fn recipe_id(&self) -> Result<String> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(b"rbq.blob-recipe.v1\0fixed-v1\0");
        hash.update(self.domain.as_bytes());
        hash.update(self.sha256.as_bytes());
        hash.update(self.size.to_be_bytes());
        hash.update(self.chunk_bytes.to_be_bytes());
        hash.update((self.chunks.len() as u64).to_be_bytes());
        for chunk in &self.chunks {
            hash.update(chunk.sha256().as_bytes());
            hash.update(chunk.size().to_be_bytes());
        }
        Ok(format!("{:x}", hash.finalize()))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_RECIPE_BYTES, "recipe exceeds byte limit");
        let recipe: Self = serde_json::from_slice(bytes)?;
        recipe.validate()?;
        Ok(recipe)
    }
}

/// Ingest a reader into the selected domain. A failure can leave unreferenced
/// immutable chunks, never a published root. The input must be owner-staged
/// and stable; reading a live file is not an application-consistent snapshot.
pub fn ingest(cas: &Cas<'_>, mut input: impl Read, chunk_bytes: u64) -> Result<BlobRecipe> {
    ensure!(
        (1..=MAX_CHUNK_BYTES).contains(&chunk_bytes),
        "invalid fixed chunk size"
    );
    let mut buffer = vec![0; chunk_bytes as usize];
    let mut chunks = Vec::new();
    let mut size = 0_u64;
    let mut hash = Sha256::new();
    loop {
        let mut n = 0;
        while n < buffer.len() {
            match input.read(&mut buffer[n..]) {
                Ok(0) => break,
                Ok(read) => n += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        if n == 0 {
            break;
        }
        ensure!(chunks.len() < MAX_RECIPE_CHUNKS, "too many chunks");
        let bytes = &buffer[..n];
        hash.update(bytes);
        size += n as u64;
        chunks.push(cas.put(bytes)?.reference);
        if n < buffer.len() {
            break;
        }
    }
    let recipe = BlobRecipe {
        schema: "rbq.blob-recipe.v1".into(),
        domain: cas.domain().into(),
        sha256: format!("{:x}", hash.finalize()),
        size,
        chunk_bytes,
        chunks,
    };
    recipe.validate()?;
    Ok(recipe)
}

fn reconstruct(cas: &Cas<'_>, recipe: &BlobRecipe, mut output: impl Write) -> Result<()> {
    recipe.validate()?;
    ensure!(cas.domain() == recipe.domain, "wrong CAS domain");
    let mut hash = Sha256::new();
    for chunk in &recipe.chunks {
        let bytes = cas.read_verified(chunk)?;
        hash.update(&bytes);
        output.write_all(&bytes)?;
    }
    ensure!(
        format!("{:x}", hash.finalize()) == recipe.sha256,
        "whole-blob digest mismatch"
    );
    Ok(())
}

pub fn verify(cas: &Cas<'_>, recipe: &BlobRecipe) -> Result<()> {
    reconstruct(cas, recipe, std::io::sink())
}

/// Reconstruct into a private temporary file and publish only verified bytes.
/// Existing destinations are never replaced. The target directory must be
/// trusted and already exist. Directory durability is not claimed.
pub fn restore_new(cas: &Cas<'_>, recipe: &BlobRecipe, target: &Path) -> Result<()> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    reconstruct(cas, recipe, &mut temp)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const DOMAIN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn recipe_vector_is_language_independent() -> Result<()> {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/blob-recipe.v1.vectors.json"
        ))?;
        let recipe = BlobRecipe::from_json(&serde_json::to_vec(&vector["recipe"])?)?;
        assert_eq!(recipe.recipe_id()?, vector["recipe_id"].as_str().unwrap());
        Ok(())
    }

    #[cfg(feature = "storage-object-store")]
    #[test]
    fn roundtrip_rechunk_corruption_and_no_clobber() -> Result<()> {
        let root = tempfile::tempdir()?;
        let storage = crate::FsObjectStorage::open(root.path().join("store"))?;
        let cas = Cas::new(&storage, DOMAIN)?;
        let data = b"hello world";
        let a = ingest(&cas, &data[..], 5)?;
        let b = ingest(&cas, &data[..], 4)?;
        assert_eq!(a.sha256, b.sha256);
        assert_ne!(a.recipe_id()?, b.recipe_id()?);
        verify(&cas, &a)?;
        verify(&cas, &b)?;
        let target = root.path().join("restored");
        restore_new(&cas, &a, &target)?;
        assert_eq!(std::fs::read(&target)?, data);
        assert!(restore_new(&cas, &b, &target).is_err());
        let mut tampered = a.clone();
        tampered.sha256 = "a".repeat(64);
        let bad = root.path().join("bad");
        assert!(restore_new(&cas, &tampered, &bad).is_err());
        assert!(!bad.exists());
        let empty = ingest(&cas, &b""[..], 4)?;
        verify(&cas, &empty)?;
        assert!(empty.chunks.is_empty());
        Ok(())
    }

    #[test]
    fn invalid_structure_fails_before_reads() -> Result<()> {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/blob-recipe.v1.vectors.json"
        ))?;
        let mut recipe = BlobRecipe::from_json(&serde_json::to_vec(&vector["recipe"])?)?;
        recipe.size += 1;
        assert!(recipe.validate().is_err());
        Ok(())
    }
}
