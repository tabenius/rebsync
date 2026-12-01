//! Engine-neutral backup orchestration. Snapshot readability is weaker than
//! full repository checks or independent restoration.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    RusticNative,
    ResticCli,
}

pub fn validate_snapshot_prefix(id: &str) -> Result<()> {
    ensure!(
        (8..=64).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid snapshot identifier"
    );
    Ok(())
}

pub fn validate_snapshot_id(id: &str) -> Result<()> {
    validate_snapshot_prefix(id)?;
    ensure!(id.len() == 64, "full snapshot identity required");
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotObservation {
    pub schema: String,
    pub engine: EngineKind,
    pub snapshot_id: String,
    pub tree_id: String,
    pub stage: String,
}

impl SnapshotObservation {
    pub fn new(engine: EngineKind, id: &str, tree: &str) -> Result<Self> {
        validate_snapshot_id(id)?;
        validate_snapshot_id(tree)?;
        Ok(Self {
            schema: "rbq.backup-observation.v1".into(),
            engine,
            snapshot_id: id.into(),
            tree_id: tree.into(),
            stage: "snapshot_readable".into(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == "rbq.backup-observation.v1" && self.stage == "snapshot_readable",
            "unknown backup observation profile"
        );
        validate_snapshot_id(&self.snapshot_id)?;
        validate_snapshot_id(&self.tree_id)
    }
}

/// A selected, already authorized repository. Engine implementations must
/// not include secrets in errors or receipts. No delete, prune or init API.
pub trait BackupEngine {
    fn kind(&self) -> EngineKind;
    /// Return the exact full ID of the created snapshot.
    fn backup(&mut self, source: &Path, tag: &str) -> Result<String>;
    fn observe_snapshot(&mut self, source: &Path, id: &str) -> Result<SnapshotObservation>;
    /// Materialize into an existing caller-owned private empty directory.
    /// This may leave partial files on failure; never call on a live tree.
    /// Success is not independent content comparison.
    fn restore_into_empty(&mut self, id: &str, target: &Path) -> Result<()>;
}

pub fn require_empty_destination(target: &Path) -> Result<()> {
    ensure!(
        std::fs::symlink_metadata(target)?.is_dir(),
        "restore destination must be a real existing directory"
    );
    ensure!(
        std::fs::read_dir(target)?.next().is_none(),
        "restore destination must be empty"
    );
    Ok(())
}

/// Never retry a failed write with a different engine. A failed operation
/// can have committed remotely despite a lost acknowledgement.
pub fn backup_observed(
    engine: &mut dyn BackupEngine,
    source: &Path,
    tag: &str,
) -> Result<SnapshotObservation> {
    let id = engine.backup(source, tag)?;
    validate_snapshot_id(&id)?;
    let observed = engine.observe_snapshot(source, &id)?;
    observed.validate()?;
    ensure!(
        observed.engine == engine.kind() && observed.snapshot_id == id,
        "backup engine observation mismatch"
    );
    Ok(observed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        mismatch: bool,
        writes: usize,
    }

    impl BackupEngine for Fixture {
        fn kind(&self) -> EngineKind {
            EngineKind::RusticNative
        }

        fn backup(&mut self, _: &Path, _: &str) -> Result<String> {
            self.writes += 1;
            Ok("a".repeat(64))
        }

        fn observe_snapshot(&mut self, _: &Path, id: &str) -> Result<SnapshotObservation> {
            let other = "b".repeat(64);
            SnapshotObservation::new(
                self.kind(),
                if self.mismatch { &other } else { id },
                &"c".repeat(64),
            )
        }

        fn restore_into_empty(&mut self, _: &str, _: &Path) -> Result<()> {
            anyhow::bail!("not implemented in fixture")
        }
    }

    #[test]
    fn exact_identity_and_no_fallback_after_observation_failure() -> Result<()> {
        let mut engine = Fixture {
            mismatch: false,
            writes: 0,
        };
        let observed = backup_observed(&mut engine, Path::new("."), "test")?;
        assert_eq!(observed.stage, "snapshot_readable");
        engine.mismatch = true;
        assert!(backup_observed(&mut engine, Path::new("."), "test").is_err());
        assert_eq!(engine.writes, 2);
        assert!(validate_snapshot_id("latest").is_err());
        Ok(())
    }
}
