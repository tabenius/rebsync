//! Independent content comparison of stable, private staged trees.
//! Not a full filesystem metadata, ACL, xattr, sparse extent or symlink profile.
use crate::backup::{EngineKind, validate_snapshot_id};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path};

const MAX_ENTRIES: usize = 100_000;
const MAX_PATH_BYTES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Entry {
    Directory,
    File { size: u64, sha256: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub schema: String,
    pub entries: BTreeMap<String, Entry>,
}

fn relative(root: &Path, path: &Path) -> Result<String> {
    let relative = path.strip_prefix(root)?;
    let mut parts = Vec::new();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            anyhow::bail!("nonrelative inventory path");
        };
        let part = part.to_str().context("non-UTF8 path not supported")?;
        ensure!(
            !part.is_empty() && !part.contains('\\') && !part.chars().any(char::is_control),
            "unsupported inventory path"
        );
        parts.push(part);
    }
    let path = parts.join("/");
    ensure!(
        !path.is_empty() && path.len() <= MAX_PATH_BYTES,
        "invalid path length"
    );
    Ok(path)
}

impl Inventory {
    /// Capture independently before backup or after restoration. Source and
    /// ancestors must be trusted and stable; do not capture a live database.
    pub fn capture(root: &Path) -> Result<Self> {
        ensure!(
            std::fs::symlink_metadata(root)?.is_dir(),
            "expected real root directory"
        );
        let mut entries = BTreeMap::new();
        for entry in walkdir::WalkDir::new(root).min_depth(1).follow_links(false) {
            let entry = entry?;
            ensure!(
                entries.len() < MAX_ENTRIES,
                "inventory entry limit exceeded"
            );
            let path = relative(root, entry.path())?;
            let ty = entry.file_type();
            let record = if ty.is_dir() {
                Entry::Directory
            } else {
                ensure!(ty.is_file(), "unsupported symlink or special file");
                let mut file = std::fs::File::open(entry.path())?;
                let mut hash = Sha256::new();
                let mut buffer = vec![0; 1024 * 1024];
                let mut size = 0_u64;
                loop {
                    let n = file.read(&mut buffer)?;
                    if n == 0 {
                        break;
                    }
                    size = size.checked_add(n as u64).context("size overflow")?;
                    hash.update(&buffer[..n]);
                }
                Entry::File {
                    size,
                    sha256: format!("{:x}", hash.finalize()),
                }
            };
            ensure!(
                entries.insert(path, record).is_none(),
                "duplicate inventory path"
            );
        }
        let inventory = Self {
            schema: "rbq.recovery-inventory.v1".into(),
            entries,
        };
        inventory.digest()?;
        Ok(inventory)
    }

    /// Canonical identity independent of JSON order and platform separators.
    pub fn digest(&self) -> Result<String> {
        ensure!(
            self.schema == "rbq.recovery-inventory.v1",
            "unknown inventory profile"
        );
        ensure!(self.entries.len() <= MAX_ENTRIES, "too many entries");
        let mut hash = Sha256::new();
        hash.update(b"rbq.recovery-inventory.v1\0");
        hash.update((self.entries.len() as u64).to_be_bytes());
        for (path, entry) in &self.entries {
            ensure!(
                !path.is_empty()
                    && path.len() <= MAX_PATH_BYTES
                    && !path.contains('\\')
                    && !path.chars().any(char::is_control)
                    && path
                        .split('/')
                        .all(|p| !p.is_empty() && p != "." && p != ".."),
                "invalid inventory path"
            );
            if let Some((parent, _)) = path.rsplit_once('/') {
                ensure!(
                    self.entries.get(parent) == Some(&Entry::Directory),
                    "missing parent"
                );
            }
            hash.update((path.len() as u64).to_be_bytes());
            hash.update(path.as_bytes());
            match entry {
                Entry::Directory => hash.update([0]),
                Entry::File { size, sha256 } => {
                    validate_snapshot_id(sha256)?;
                    ensure!(
                        *size <= 9_007_199_254_740_991,
                        "file size exceeds wire range"
                    );
                    hash.update([1]);
                    hash.update(size.to_be_bytes());
                    hash.update(sha256.as_bytes());
                }
            }
        }
        Ok(format!("{:x}", hash.finalize()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryComparison {
    pub schema: String,
    pub engine: EngineKind,
    pub snapshot_id: String,
    pub repository: String,
    pub expected_sha256: String,
    pub restored_sha256: String,
    pub missing: u64,
    pub extra: u64,
    pub changed: u64,
    pub matched: bool,
}

/// A comparison observation, not a signature, remote-location attestation,
/// or proof that the supplied expected inventory was captured independently.
pub fn compare(
    expected: &Inventory,
    restored: &Inventory,
    engine: EngineKind,
    repository: &str,
    snapshot_id: &str,
) -> Result<RecoveryComparison> {
    validate_snapshot_id(snapshot_id)?;
    ensure!(
        repository.len() == 32
            && repository
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid opaque repository ID"
    );
    let expected_sha256 = expected.digest()?;
    let restored_sha256 = restored.digest()?;
    let missing = expected
        .entries
        .keys()
        .filter(|p| !restored.entries.contains_key(*p))
        .count() as u64;
    let extra = restored
        .entries
        .keys()
        .filter(|p| !expected.entries.contains_key(*p))
        .count() as u64;
    let changed = expected
        .entries
        .iter()
        .filter(|(p, entry)| {
            restored
                .entries
                .get(*p)
                .is_some_and(|actual| actual != *entry)
        })
        .count() as u64;
    let matched = missing == 0 && extra == 0 && changed == 0 && expected_sha256 == restored_sha256;
    Ok(RecoveryComparison {
        schema: "rbq.recovery-comparison.v1".into(),
        engine,
        snapshot_id: snapshot_id.into(),
        repository: repository.into(),
        expected_sha256,
        restored_sha256,
        missing,
        extra,
        changed,
        matched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_comparison_and_failure_categories() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let source = tmp.path().join("source");
        std::fs::create_dir(&source)?;
        std::fs::create_dir(source.join("empty"))?;
        std::fs::write(source.join("changed"), b"before")?;
        std::fs::write(source.join("missing"), b"data")?;
        let expected = Inventory::capture(&source)?;
        let same = compare(
            &expected,
            &expected,
            EngineKind::ResticCli,
            &"1".repeat(32),
            &"a".repeat(64),
        )?;
        assert!(same.matched);
        std::fs::remove_file(source.join("missing"))?;
        std::fs::write(source.join("changed"), b"after!")?;
        std::fs::write(source.join("extra"), b"data")?;
        let actual = Inventory::capture(&source)?;
        let different = compare(
            &expected,
            &actual,
            EngineKind::RusticNative,
            &"1".repeat(32),
            &"a".repeat(64),
        )?;
        assert_eq!(
            (different.missing, different.extra, different.changed),
            (1, 1, 1)
        );
        assert!(!different.matched);
        Ok(())
    }
}
