//! Transport-independent verified content sessions. The host chooses
//! capabilities and resource budgets; neither offsets nor credit grant access.
use crate::{
    blob::{self, BlobRecipe},
    cas::{Cas, ChunkPut, ChunkRef, ChunkSource},
};
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug)]
pub struct SessionPolicy {
    /// Maximum bytes accepted or returned per call, selected by the host.
    pub call_bytes: usize,
    /// Maximum original bytes verified or staged per operation.
    pub operation_bytes: u64,
}

impl SessionPolicy {
    fn validate(self, size: u64) -> Result<()> {
        ensure!(self.call_bytes > 0, "zero call budget");
        ensure!(size <= self.operation_bytes, "operation budget exceeded");
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeReport {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadEvent {
    Data(Vec<u8>),
    End(RangeReport),
}

/// Verified bytes only. No path, transport, or durable publication claim.
pub struct ReadSession {
    policy: SessionPolicy,
    bytes: Vec<u8>,
    report: RangeReport,
    at: usize,
    closed: bool,
}

impl ReadSession {
    pub fn open_blob(
        source: &dyn ChunkSource,
        recipe: &BlobRecipe,
        offset: u64,
        length: u64,
        policy: SessionPolicy,
    ) -> Result<Self> {
        policy.validate(recipe.size)?;
        let end = offset.checked_add(length).filter(|end| *end <= recipe.size);
        let end = end.ok_or_else(|| anyhow::anyhow!("invalid range"))?;
        let capacity = usize::try_from(length)?;
        let mut sink = RangeSink {
            offset,
            end,
            at: 0,
            bytes: Vec::new(),
        };
        sink.bytes.try_reserve_exact(capacity)?;
        // Verify all original bytes, retain only the requested range.
        blob::reconstruct(source, recipe, &mut sink)?;
        ensure!(sink.bytes.len() == capacity, "short verified range");
        Ok(Self::new(sink.bytes, offset, policy))
    }

    pub fn open_chunk(
        source: &dyn ChunkSource,
        reference: &ChunkRef,
        offset: u64,
        length: u64,
        policy: SessionPolicy,
    ) -> Result<Self> {
        policy.validate(reference.size())?;
        ensure!(source.domain() == reference.domain(), "wrong CAS domain");
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= reference.size());
        let end = end.ok_or_else(|| anyhow::anyhow!("invalid range"))?;
        let bytes = source.read_chunk(reference)?;
        ensure!(
            bytes.len() as u64 == reference.size(),
            "chunk size mismatch"
        );
        ensure!(
            format!("{:x}", Sha256::digest(&bytes)) == reference.sha256(),
            "chunk digest mismatch"
        );
        Ok(Self::new(
            bytes[usize::try_from(offset)?..usize::try_from(end)?].to_vec(),
            offset,
            policy,
        ))
    }

    fn new(bytes: Vec<u8>, offset: u64, policy: SessionPolicy) -> Self {
        let report = RangeReport {
            offset,
            length: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(&bytes)),
        };
        Self {
            policy,
            bytes,
            report,
            at: 0,
            closed: false,
        }
    }

    pub fn policy(&self) -> SessionPolicy {
        self.policy
    }

    pub fn progress(&self) -> u64 {
        self.at as u64
    }

    pub fn read(&mut self, credit: u64) -> Result<ReadEvent> {
        ensure!(!self.closed && credit > 0, "closed session or zero credit");
        if self.at == self.bytes.len() {
            self.closed = true;
            return Ok(ReadEvent::End(self.report.clone()));
        }
        let count = credit
            .min(self.policy.call_bytes as u64)
            .min((self.bytes.len() - self.at) as u64) as usize;
        let end = self.at + count;
        let data = self.bytes[self.at..end].to_vec();
        self.at = end;
        Ok(ReadEvent::Data(data))
    }

    pub fn cancel(&mut self) {
        self.closed = true;
        self.bytes.clear();
    }
}

struct RangeSink {
    offset: u64,
    end: u64,
    at: u64,
    bytes: Vec<u8>,
}

impl Write for RangeSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.at + buf.len() as u64;
        let start = self.at.max(self.offset);
        let end = next.min(self.end);
        if start < end {
            self.bytes
                .extend_from_slice(&buf[(start - self.at) as usize..(end - self.at) as usize]);
        }
        self.at = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A host-selected staging buffer. Nothing is published until commit verifies
/// the exact expected identity. Dropping or aborting discards staged bytes.
/// The host must also bound aggregate concurrent session memory.
pub struct ChunkStage {
    expected: ChunkRef,
    policy: SessionPolicy,
    bytes: Vec<u8>,
}

impl ChunkStage {
    pub fn new(expected: ChunkRef, selected_domain: &str, policy: SessionPolicy) -> Result<Self> {
        ensure!(expected.domain() == selected_domain, "wrong CAS domain");
        policy.validate(expected.size())?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(usize::try_from(expected.size())?)?;
        Ok(Self {
            expected,
            policy,
            bytes,
        })
    }

    pub fn policy(&self) -> SessionPolicy {
        self.policy
    }

    pub fn progress(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn append(&mut self, data: &[u8]) -> Result<u64> {
        ensure!(
            data.len() as u64 <= self.expected.size() - self.progress(),
            "staging length exceeded"
        );
        let count = data.len().min(self.policy.call_bytes);
        self.bytes.extend_from_slice(&data[..count]);
        Ok(count as u64)
    }

    pub fn commit(self, cas: &Cas<'_>) -> Result<ChunkPut> {
        ensure!(cas.domain() == self.expected.domain(), "wrong CAS domain");
        ensure!(
            self.progress() == self.expected.size(),
            "short staged chunk"
        );
        ensure!(
            format!("{:x}", Sha256::digest(&self.bytes)) == self.expected.sha256(),
            "staged chunk digest mismatch"
        );
        Ok(cas.put(&self.bytes)?)
    }

    pub fn abort(self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ObjectStorage, storage::MemoryObjectStorage};

    const DOMAIN: &str = "0123456789abcdef0123456789abcdef";
    const POLICY: SessionPolicy = SessionPolicy {
        call_bytes: 3,
        operation_bytes: 1024,
    };

    #[test]
    fn exact_range_credit_and_terminal_state() -> Result<()> {
        let storage = MemoryObjectStorage::new();
        let cas = Cas::new(&storage, DOMAIN)?;
        let recipe = blob::ingest(&cas, &b"hello world"[..], 5)?;
        let mut session = ReadSession::open_blob(&cas, &recipe, 1, 8, POLICY)?;
        assert_eq!(session.read(99)?, ReadEvent::Data(b"ell".to_vec()));
        assert_eq!(session.read(1)?, ReadEvent::Data(b"o".to_vec()));
        assert_eq!(session.read(99)?, ReadEvent::Data(b" wo".to_vec()));
        assert_eq!(session.read(99)?, ReadEvent::Data(b"r".to_vec()));
        assert_eq!(session.progress(), 8);
        assert_eq!(
            session.read(1)?,
            ReadEvent::End(RangeReport {
                offset: 1,
                length: 8,
                sha256: format!("{:x}", Sha256::digest(b"ello wor")),
            })
        );
        assert!(session.read(1).is_err());
        assert!(ReadSession::open_blob(&cas, &recipe, 11, 1, POLICY).is_err());
        let mut empty = ReadSession::open_blob(&cas, &recipe, 11, 0, POLICY)?;
        assert!(matches!(empty.read(1)?, ReadEvent::End(_)));
        let mut chunk = ReadSession::open_chunk(&cas, &recipe.chunks[0], 0, 5, POLICY)?;
        chunk.cancel();
        assert!(chunk.read(1).is_err());

        // Corruption outside the requested range must still refuse the read.
        storage.delete(&recipe.chunks[2].key()?)?;
        assert!(ReadSession::open_blob(&cas, &recipe, 0, 1, POLICY).is_err());
        Ok(())
    }

    #[test]
    fn commit_checks_identity_before_immutable_publication() -> Result<()> {
        let storage = MemoryObjectStorage::new();
        let cas = Cas::new(&storage, DOMAIN)?;
        let digest = format!("{:x}", Sha256::digest(b"abcde"));
        let expected = ChunkRef::new(DOMAIN, &digest, 5)?;
        let mut bad = ChunkStage::new(expected.clone(), DOMAIN, POLICY)?;
        assert_eq!(bad.append(b"xxxxx")?, 3);
        assert_eq!(bad.append(b"xx")?, 2);
        assert!(bad.commit(&cas).is_err());
        assert!(storage.list_prefix("", 0)?.is_empty());
        let mut short = ChunkStage::new(expected.clone(), DOMAIN, POLICY)?;
        short.append(b"a")?;
        assert!(short.commit(&cas).is_err());
        let abandoned = ChunkStage::new(expected.clone(), DOMAIN, POLICY)?;
        abandoned.abort();
        assert!(storage.list_prefix("", 0)?.is_empty());
        for created in [true, false] {
            let mut stage = ChunkStage::new(expected.clone(), DOMAIN, POLICY)?;
            assert_eq!(stage.append(b"abcde")?, 3);
            assert_eq!(stage.append(b"de")?, 2);
            assert_eq!(stage.commit(&cas)?.created, created);
        }
        assert_eq!(cas.read_verified(&expected)?, b"abcde");
        Ok(())
    }
}
