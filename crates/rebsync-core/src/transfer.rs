//! Destination-bound exact representation transfer primitives.
//! No networking, authorization, lease, automatic retention or encryption.
//! The caller selects the trusted recipient and binds its storage domain.
use crate::blob::BlobRecipe;
use crate::cas::{Cas, ChunkPut, ChunkRef, ChunkSource};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_DESCRIPTOR_BYTES: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub schema: String,
    pub session: String,
    pub destination: String,
    pub domain: String,
    pub recipe_id: String,
    pub representation_sha256: String,
    pub size: u64,
}

impl Intent {
    pub fn from_recipe(session: &str, destination: &str, recipe: &BlobRecipe) -> Result<Self> {
        let intent = Self {
            schema: "rbq.transfer-intent.v1".into(),
            session: session.into(),
            destination: destination.into(),
            domain: recipe.domain.clone(),
            recipe_id: recipe.recipe_id()?,
            representation_sha256: recipe.sha256.clone(),
            size: recipe.size,
        };
        intent.id()?;
        Ok(intent)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_DESCRIPTOR_BYTES,
            "intent exceeds byte limit"
        );
        let intent: Self = serde_json::from_slice(bytes)?;
        intent.id()?;
        Ok(intent)
    }

    pub fn id(&self) -> Result<String> {
        ensure!(
            self.schema == "rbq.transfer-intent.v1",
            "unknown transfer intent"
        );
        ChunkRef::new(&self.domain, &self.recipe_id, 1)?;
        ChunkRef::new(&self.session, &self.representation_sha256, 1)?;
        ChunkRef::new(&self.destination, &self.representation_sha256, 1)?;
        ensure!(
            self.size <= 17_592_186_044_416,
            "representation exceeds recipe limit"
        );
        let mut hash = Sha256::new();
        hash.update(b"rbq.transfer-intent.v1\0");
        hash.update(self.session.as_bytes());
        hash.update(self.destination.as_bytes());
        hash.update(self.domain.as_bytes());
        hash.update(self.recipe_id.as_bytes());
        hash.update(self.representation_sha256.as_bytes());
        hash.update(self.size.to_be_bytes());
        Ok(format!("{:x}", hash.finalize()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixCheckpoint {
    pub schema: String,
    pub intent_id: String,
    pub prefix_chunks: u64,
    pub prefix_bytes: u64,
    pub prefix_sha256: String,
    pub complete: bool,
}

impl PrefixCheckpoint {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_DESCRIPTOR_BYTES,
            "checkpoint exceeds byte limit"
        );
        let checkpoint: Self = serde_json::from_slice(bytes)?;
        checkpoint.id()?;
        Ok(checkpoint)
    }

    /// Canonical evidence identity, not proof that the observation is true.
    pub fn id(&self) -> Result<String> {
        ensure!(
            self.schema == "rbq.transfer-prefix.v1",
            "unknown checkpoint profile"
        );
        let dummy = "0".repeat(32);
        ChunkRef::new(&dummy, &self.intent_id, 1)?;
        ChunkRef::new(&dummy, &self.prefix_sha256, 1)?;
        ensure!(
            self.prefix_chunks <= crate::blob::MAX_RECIPE_CHUNKS as u64
                && self.prefix_bytes <= 17_592_186_044_416,
            "prefix exceeds recipe limits"
        );
        let mut hash = Sha256::new();
        hash.update(b"rbq.transfer-prefix.v1\0");
        hash.update(self.intent_id.as_bytes());
        hash.update(self.prefix_chunks.to_be_bytes());
        hash.update(self.prefix_bytes.to_be_bytes());
        hash.update(self.prefix_sha256.as_bytes());
        hash.update([u8::from(self.complete)]);
        Ok(format!("{:x}", hash.finalize()))
    }
}

/// Immutable binding of a trusted destination, intent and exact blob recipe.
/// Neither the source nor a received descriptor can choose the local domain.
pub struct Transfer<'a> {
    intent: &'a Intent,
    recipe: &'a BlobRecipe,
}

impl<'a> Transfer<'a> {
    pub fn new(
        intent: &'a Intent,
        recipe: &'a BlobRecipe,
        destination: &str,
        domain: &str,
    ) -> Result<Self> {
        intent.id()?;
        ensure!(
            intent.destination == destination && intent.domain == domain,
            "transfer outside selected destination/domain"
        );
        ensure!(
            recipe.domain == domain
                && recipe.recipe_id()? == intent.recipe_id
                && recipe.sha256 == intent.representation_sha256
                && recipe.size == intent.size,
            "intent recipe mismatch"
        );
        Ok(Self { intent, recipe })
    }

    /// Accept an exact recipe chunk, possibly out of order. Transport frames
    /// smaller than a recipe chunk must be assembled in bounded staging by
    /// the transport adapter before calling this method.
    pub fn receive(&self, cas: &Cas<'_>, index: usize, bytes: &[u8]) -> Result<ChunkPut> {
        ensure!(cas.domain() == self.intent.domain, "wrong receiving domain");
        let expected = self
            .recipe
            .chunks
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("fragment index outside recipe"))?;
        ensure!(
            bytes.len() as u64 == expected.size(),
            "fragment size mismatch"
        );
        ensure!(
            format!("{:x}", Sha256::digest(bytes)) == expected.sha256(),
            "fragment digest mismatch"
        );
        let put = cas.put(bytes)?;
        ensure!(
            put.reference == *expected,
            "published fragment identity mismatch"
        );
        Ok(put)
    }

    /// Recompute exact contiguous prefix evidence from the selected receiver.
    /// No scan of arbitrary keys and no credit for gaps or later chunks.
    /// One verified chunk is held at a time; callers bound work by count.
    pub fn checkpoint(
        &self,
        source: &dyn ChunkSource,
        prefix_chunks: usize,
    ) -> Result<PrefixCheckpoint> {
        ensure!(
            source.domain() == self.intent.domain,
            "wrong checkpoint domain"
        );
        ensure!(
            prefix_chunks <= self.recipe.chunks.len(),
            "prefix exceeds recipe"
        );
        let mut hash = Sha256::new();
        let mut bytes = 0_u64;
        for chunk in &self.recipe.chunks[..prefix_chunks] {
            let data = source.read_chunk(chunk)?;
            ensure!(data.len() as u64 == chunk.size(), "fragment size mismatch");
            ensure!(
                format!("{:x}", Sha256::digest(&data)) == chunk.sha256(),
                "fragment digest mismatch"
            );
            bytes += chunk.size();
            hash.update(&data);
        }
        let prefix_sha256 = format!("{:x}", hash.finalize());
        let complete = prefix_chunks == self.recipe.chunks.len();
        if complete {
            ensure!(
                bytes == self.intent.size && prefix_sha256 == self.intent.representation_sha256,
                "complete representation mismatch"
            );
        }
        Ok(PrefixCheckpoint {
            schema: "rbq.transfer-prefix.v1".into(),
            intent_id: self.intent.id()?,
            prefix_chunks: prefix_chunks as u64,
            prefix_bytes: bytes,
            prefix_sha256,
            complete,
        })
    }

    /// Revalidate a retained checkpoint against actual destination bytes.
    pub fn verify_checkpoint(
        &self,
        source: &dyn ChunkSource,
        expected: &PrefixCheckpoint,
    ) -> Result<()> {
        expected.id()?;
        ensure!(
            expected.intent_id == self.intent.id()?,
            "checkpoint intent mismatch"
        );
        let actual = self.checkpoint(source, usize::try_from(expected.prefix_chunks)?)?;
        ensure!(actual == *expected, "checkpoint evidence mismatch");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = "0123456789abcdef0123456789abcdef";
    const DESTINATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SESSION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[cfg(feature = "storage-object-store")]
    #[test]
    fn interrupted_exact_transfer_revalidates_prefix_and_reuses_chunks() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = crate::FsObjectStorage::open(root.path().join("source"))?;
        let target = crate::FsObjectStorage::open(root.path().join("target"))?;
        let source = Cas::new(&source, DOMAIN)?;
        let target_cas = Cas::new(&target, DOMAIN)?;
        let recipe = crate::blob::ingest(&source, &b"hello world"[..], 5)?;
        let intent = Intent::from_recipe(SESSION, DESTINATION, &recipe)?;
        assert!(Transfer::new(&intent, &recipe, SESSION, DOMAIN).is_err());
        let transfer = Transfer::new(&intent, &recipe, DESTINATION, DOMAIN)?;
        assert!(transfer.receive(&target_cas, 0, b"wrong").is_err());
        assert!(transfer.receive(&target_cas, 3, b"").is_err());
        // Later fragments can arrive first, but do not complete the prefix.
        assert!(transfer.receive(&target_cas, 1, b" worl")?.created);
        assert!(transfer.checkpoint(&target_cas, 2).is_err());
        let zero = transfer.checkpoint(&target_cas, 0)?;
        assert!(!zero.complete);
        assert_eq!(zero.prefix_bytes, 0);
        assert!(transfer.receive(&target_cas, 0, b"hello")?.created);
        let prefix = transfer.checkpoint(&target_cas, 2)?;
        assert_eq!(prefix.prefix_bytes, 10);
        assert!(!prefix.complete);
        // Recreate receiver binding after interruption.
        let resumed = Transfer::new(&intent, &recipe, DESTINATION, DOMAIN)?;
        resumed.verify_checkpoint(&target_cas, &prefix)?;
        assert!(!resumed.receive(&target_cas, 0, b"hello")?.created);
        resumed.receive(&target_cas, 2, b"d")?;
        let full = resumed.checkpoint(&target_cas, 3)?;
        assert!(full.complete);
        assert_eq!(full.prefix_sha256, recipe.sha256);
        let catalog = crate::blob::RecipeStore::new(&target, DOMAIN)?;
        catalog.publish(&recipe)?;
        let restored = root.path().join("restored");
        crate::blob::restore_new(&target_cas, &recipe, &restored)?;
        assert_eq!(std::fs::read(restored)?, b"hello world");
        crate::ObjectStorage::put(&target, &recipe.chunks[0].key()?, b"wrong")?;
        assert!(resumed.verify_checkpoint(&target_cas, &prefix).is_err());
        Ok(())
    }

    #[test]
    fn checkpoint_identity_changes_with_progress() -> Result<()> {
        let mut checkpoint = PrefixCheckpoint {
            schema: "rbq.transfer-prefix.v1".into(),
            intent_id: "a".repeat(64),
            prefix_chunks: 0,
            prefix_bytes: 0,
            prefix_sha256: format!("{:x}", Sha256::digest([])),
            complete: false,
        };
        let before = checkpoint.id()?;
        checkpoint.complete = true;
        assert_ne!(before, checkpoint.id()?);
        Ok(())
    }
}
