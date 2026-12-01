//! Portable fixed-size reconstruction recipes over the immutable CAS.
//! The caller owns root publication, authorization, retention and durability.
use crate::cas::{Cas, ChunkRef, ChunkSource, MAX_CHUNK_BYTES};
use crate::{ObjectKey, ObjectStorage, PutOutcome, StorageError};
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

pub(crate) fn reconstruct(
    source: &dyn ChunkSource,
    recipe: &BlobRecipe,
    mut output: impl Write,
) -> Result<()> {
    recipe.validate()?;
    ensure!(source.domain() == recipe.domain, "wrong CAS domain");
    let mut hash = Sha256::new();
    for chunk in &recipe.chunks {
        let bytes = source.read_chunk(chunk)?;
        ensure!(bytes.len() as u64 == chunk.size(), "chunk size mismatch");
        ensure!(
            format!("{:x}", Sha256::digest(&bytes)) == chunk.sha256(),
            "chunk digest mismatch"
        );
        hash.update(&bytes);
        output.write_all(&bytes)?;
    }
    ensure!(
        format!("{:x}", hash.finalize()) == recipe.sha256,
        "whole-blob digest mismatch"
    );
    Ok(())
}

pub fn verify(source: &dyn ChunkSource, recipe: &BlobRecipe) -> Result<()> {
    reconstruct(source, recipe, std::io::sink())
}

/// Verify original OCI blob bytes using an explicitly selected domain recipe.
/// The OCI descriptor digest names original bytes, NOT the recipe ID, a
/// storage key, or an authorization. The caller must authorize the domain,
/// recipe and format graph separately. No publication or restoration claim.
pub fn verify_oci_blob(
    source: &dyn ChunkSource,
    recipe: &BlobRecipe,
    digest: &str,
    size: u64,
    max_bytes: u64,
) -> Result<()> {
    ensure!(size <= max_bytes, "OCI blob exceeds byte budget");
    let raw = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow::anyhow!("expected OCI sha256 digest"))?;
    recipe.validate()?;
    ensure!(
        raw == recipe.sha256 && size == recipe.size,
        "OCI descriptor does not match original-byte recipe identity"
    );
    verify(source, recipe)
}

/// Reconstruct into a private temporary file and publish only verified bytes.
/// Existing destinations are never replaced. The target directory must be
/// trusted and already exist. Directory durability is not claimed.
pub fn restore_new(source: &dyn ChunkSource, recipe: &BlobRecipe, target: &Path) -> Result<()> {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    reconstruct(source, recipe, &mut temp)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(target)?;
    Ok(())
}

/// Domain-bound immutable recipe catalog, not an ownership/root index.
/// No listing, pruning, remote endpoint or implicit fallback.
pub struct RecipeStore<'a> {
    storage: &'a dyn ObjectStorage,
    domain: String,
}

impl<'a> RecipeStore<'a> {
    pub fn new(storage: &'a dyn ObjectStorage, domain: &str) -> Result<Self> {
        Cas::new(storage, domain)?;
        Ok(Self {
            storage,
            domain: domain.into(),
        })
    }

    fn key(&self, id: &str) -> Result<ObjectKey> {
        ChunkRef::new(&self.domain, id, 1)?;
        Ok(ObjectKey::parse(&format!(
            "cas/v1/domains/{}/recipes/sha256/{}/{}.json",
            self.domain,
            &id[..2],
            id
        ))?)
    }

    /// Check the exact recipe identity and selected domain before return.
    /// Referenced chunk availability must still be verified separately.
    pub fn load(&self, id: &str) -> Result<BlobRecipe> {
        let key = self.key(id)?;
        ensure!(
            self.storage.capabilities().range_reads,
            "range reads required"
        );
        let size = self.storage.head(&key)?.size;
        ensure!(
            size > 0 && size <= MAX_RECIPE_BYTES as u64,
            "invalid recipe object size"
        );
        let mut bytes = Vec::with_capacity(size as usize);
        let mut start = 0;
        while start < size {
            let end = (start + 1024 * 1024).min(size);
            let block = self.storage.get_range(&key, start..end)?;
            ensure!(block.len() as u64 == end - start, "invalid recipe range");
            bytes.extend_from_slice(&block);
            start = end;
        }
        let recipe = BlobRecipe::from_json(&bytes)?;
        ensure!(
            recipe.domain == self.domain && recipe.recipe_id()? == id,
            "recipe identity mismatch"
        );
        Ok(recipe)
    }

    /// Publish only after reconstructing the complete original bytes through
    /// the selected local loose CAS. An alternative chunk source may be used
    /// for reads, but cannot yet authorize publishing a new catalog record.
    /// A returned ID is not a retained root or remote durability receipt.
    pub fn publish(&self, recipe: &BlobRecipe) -> Result<(String, bool)> {
        let caps = self.storage.capabilities();
        ensure!(
            caps.atomic_create_if_absent && caps.range_reads,
            "atomic create and ranges required"
        );
        let cas = Cas::new(self.storage, &self.domain)?;
        verify(&cas, recipe)?;
        let id = recipe.recipe_id()?;
        let key = self.key(&id)?;
        let bytes = serde_json::to_vec(recipe)?;
        ensure!(
            bytes.len() <= MAX_RECIPE_BYTES,
            "recipe byte limit exceeded"
        );
        let created = match self.storage.head(&key) {
            Ok(_) => false,
            Err(StorageError::NotFound(_)) => matches!(
                self.storage.put_if_absent(&key, &bytes)?,
                PutOutcome::Created(_)
            ),
            Err(error) => return Err(error.into()),
        };
        ensure!(self.load(&id)? == *recipe, "stored recipe differs");
        Ok((id, created))
    }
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

    #[test]
    fn roundtrip_rechunk_corruption_and_no_clobber() -> Result<()> {
        let root = tempfile::tempdir()?;
        let storage = crate::storage::MemoryObjectStorage::new();
        let cas = Cas::new(&storage, DOMAIN)?;
        let data = b"hello world";
        let a = ingest(&cas, &data[..], 5)?;
        let b = ingest(&cas, &data[..], 4)?;
        assert_eq!(a.sha256, b.sha256);
        assert_ne!(a.recipe_id()?, b.recipe_id()?);
        let recipes = RecipeStore::new(&storage, DOMAIN)?;
        let (id, created) = recipes.publish(&a)?;
        assert!(created);
        assert_eq!(recipes.publish(&a)?, (id.clone(), false));
        assert_eq!(recipes.load(&id)?, a);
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
        assert!(recipes.publish(&tampered).is_err());
        let missing = a.chunks[0].key()?;
        storage.delete(&missing)?;
        assert!(recipes.publish(&a).is_err());
        assert_eq!(recipes.load(&id)?, a);
        let empty = ingest(&cas, &b""[..], 4)?;
        verify(&cas, &empty)?;
        assert!(empty.chunks.is_empty());
        Ok(())
    }

    #[test]
    fn oci_identity_is_independent_of_recipe_and_domain() -> Result<()> {
        let storage = crate::storage::MemoryObjectStorage::new();
        let cas = Cas::new(&storage, DOMAIN)?;
        let data = b"hello world";
        let a = ingest(&cas, &data[..], 5)?;
        let b = ingest(&cas, &data[..], 4)?;
        let digest = "sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        verify_oci_blob(&cas, &a, digest, 11, 11)?;
        verify_oci_blob(&cas, &b, digest, 11, 11)?;
        assert_ne!(a.recipe_id()?, b.recipe_id()?);
        assert!(verify_oci_blob(&cas, &a, digest, 10, 11).is_err());
        assert!(verify_oci_blob(&cas, &a, digest, 11, 10).is_err());
        assert!(verify_oci_blob(&cas, &a, &format!("sha256:{}", a.recipe_id()?), 11, 11).is_err());
        let other = Cas::new(&storage, "fedcba9876543210fedcba9876543210")?;
        assert!(verify_oci_blob(&other, &a, digest, 11, 11).is_err());
        storage.delete(&a.chunks[0].key()?)?;
        assert!(verify_oci_blob(&cas, &a, digest, 11, 11).is_err());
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
