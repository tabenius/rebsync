use crate::{Entry, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Verified immutable entries, including explicitly incomplete arrivals.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Dag {
    entries: BTreeMap<String, Entry>,
}
impl Dag {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get(&self, digest: &str) -> Option<&Entry> {
        self.entries.get(digest)
    }
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }
    /// A valid digest is accepted even if its parents or sequence predecessors
    /// have not arrived. Call verify before deriving authoritative state.
    pub fn insert(&mut self, entry: Entry) -> Result<bool> {
        entry.verify()?;
        if self.entries.contains_key(&entry.digest) {
            return Ok(false);
        }
        self.entries.insert(entry.digest.clone(), entry);
        Ok(true)
    }
    /// Atomic set union. Invalid complete graphs remain inspectable via verify;
    /// no arrival order chooses one of two equivocating sequence slots.
    pub fn merge(&mut self, other: &Self) -> Result<()> {
        for entry in other.entries() {
            entry.verify()?;
        }
        self.entries.extend(other.entries.clone());
        Ok(())
    }
    pub fn missing_parents(&self) -> BTreeSet<String> {
        self.entries()
            .flat_map(|e| &e.parents)
            .filter(|p| !self.entries.contains_key(*p))
            .cloned()
            .collect()
    }
    /// Observed heads; completeness must be checked separately.
    pub fn heads(&self, topic: &str) -> BTreeSet<String> {
        let mut heads: BTreeSet<_> = self
            .entries()
            .filter(|e| e.topic == topic)
            .map(|e| e.digest.clone())
            .collect();
        for e in self.entries().filter(|e| e.topic == topic) {
            for p in &e.parents {
                heads.remove(p);
            }
        }
        heads
    }
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> bool {
        let mut stack = vec![descendant];
        let mut seen = BTreeSet::new();
        while let Some(d) = stack.pop() {
            if !seen.insert(d) {
                continue;
            }
            if let Some(e) = self.get(d) {
                for p in &e.parents {
                    if p == ancestor {
                        return true;
                    }
                    stack.push(p);
                }
            }
        }
        false
    }
    pub fn verify_sequences(&self) -> Result<()> {
        let mut groups: BTreeMap<(&str, &str), BTreeMap<u64, &Entry>> = BTreeMap::new();
        for e in self.entries() {
            if groups
                .entry((&e.topic, &e.author))
                .or_default()
                .insert(e.seq, e)
                .is_some()
            {
                return Err(Error::SequenceFork);
            }
        }
        for group in groups.values() {
            for (i, (&seq, _)) in group.iter().enumerate() {
                if seq != i as u64 + 1 {
                    return Err(Error::SequenceGap);
                }
            }
        }
        Ok(())
    }
    pub fn verify(&self) -> Result<()> {
        if !self.missing_parents().is_empty() {
            return Err(Error::Incomplete);
        }
        self.verify_sequences()?;
        for e in self.entries() {
            e.verify()?;
            let mut max = 0;
            for p in &e.parents {
                let parent = self.get(p).ok_or(Error::Incomplete)?;
                if parent.topic != e.topic {
                    return Err(Error::InvalidEntry);
                }
                max = max.max(parent.lamport);
            }
            if max.checked_add(1) != Some(e.lamport) {
                return Err(Error::InvalidClock);
            }
        }
        Ok(())
    }
    /// Lamport validity implies every parent sorts before its child.
    pub fn topological(&self) -> Result<Vec<&Entry>> {
        self.verify()?;
        let mut ordered: Vec<_> = self.entries().collect();
        ordered.sort_by(|a, b| (a.lamport, &a.digest).cmp(&(b.lamport, &b.digest)));
        Ok(ordered)
    }
}
