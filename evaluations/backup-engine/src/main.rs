//! Local-only native adapter evaluation. It intentionally cannot open an
//! arbitrary URL, initialize production repos, or run maintenance.
use anyhow::{Context, Result, ensure};
use rebsync_core::backup::{
    BackupEngine, EngineKind, SnapshotObservation, backup_observed,
    require_empty_destination, validate_snapshot_id,
};
use rebsync_core::recovery::{Inventory, compare};
use rustic_backend::BackendOptions;
use rustic_core::{
    BackupOptions, Credentials, LocalDestination, LsOptions, PathList, Repository,
    RepositoryOptions, RestoreOptions, SnapshotOptions,
};
use std::{path::{Path, PathBuf}, process::Command};

struct RusticLocal {
    repository: PathBuf,
    credentials: Credentials,
}

impl RusticLocal {
    fn backends(&self) -> Result<rustic_core::RepositoryBackends> {
        ensure!(self.repository.is_absolute(), "local absolute repository required");
        let path = self.repository.to_str().context("repository path must be UTF-8")?;
        Ok(BackendOptions::default().repository(path).to_backends()?)
    }
}

impl BackupEngine for RusticLocal {
    fn kind(&self) -> EngineKind {
        EngineKind::RusticNative
    }

    fn backup(&mut self, source: &Path, tag: &str) -> Result<String> {
        let repo = Repository::new(&RepositoryOptions::default(), &self.backends()?)?
            .open(&self.credentials)?
            .to_indexed_ids()?;
        let paths = PathList::from_iter([source.to_path_buf()]).sanitize()?;
        let snap = SnapshotOptions::default().add_tags(tag)?.to_snapshot()?;
        let saved = repo.backup(&BackupOptions::default(), &paths, snap)?;
        let id = saved.id.to_hex().as_str().to_owned();
        validate_snapshot_id(&id)?;
        Ok(id)
    }

    fn observe_snapshot(&mut self, _: &Path, id: &str) -> Result<SnapshotObservation> {
        validate_snapshot_id(id)?;
        let repo = Repository::new(&RepositoryOptions::default(), &self.backends()?)?
            .open(&self.credentials)?;
        let snap = repo.get_snapshot_from_str(id, |_| true)?;
        ensure!(snap.id.to_hex().as_str() == id, "snapshot mismatch");
        SnapshotObservation::new(self.kind(), id, snap.tree.to_hex().as_str())
    }

    fn restore_into_empty(&mut self, id: &str, target: &Path) -> Result<()> {
        validate_snapshot_id(id)?;
        require_empty_destination(target)?;
        let repo = Repository::new(&RepositoryOptions::default(), &self.backends()?)?
            .open(&self.credentials)?
            .to_indexed()?;
        let node = repo.node_from_snapshot_path(id, |_| true)?;
        let ls = repo.ls(&node, &LsOptions::default())?;
        let path = target.to_str().context("restore path must be UTF-8")?;
        let dest = LocalDestination::new(path, false, false)?;
        let opts = RestoreOptions::default();
        let plan = repo.prepare_restore(&opts, ls.clone(), &dest, false)?;
        repo.restore(plan, &opts, ls, &dest)?;
        Ok(())
    }
}

fn restic(repo: &Path, password: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("restic")
        .env("RESTIC_REPOSITORY", repo)
        .env("RESTIC_PASSWORD", password)
        .env_remove("RESTIC_REPOSITORY_FILE")
        .env_remove("RESTIC_PASSWORD_FILE")
        .env_remove("RESTIC_PASSWORD_COMMAND")
        .args(args)
        .output()?;
    ensure!(out.status.success(), "fixture restic operation failed");
    Ok(out.stdout)
}

/// Find the unique synthetic payload even when the restore tools preserve
/// absolute source path components differently. The fixture has one file.
fn verify_fixture(root: &Path, expected: &[u8]) -> Result<Inventory> {
    fn visit(path: &Path, found: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            if ty.is_dir() {
                visit(&entry.path(), found)?;
            } else {
                ensure!(ty.is_file(), "unexpected nonregular fixture");
                found.push(entry.path());
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    visit(root, &mut found)?;
    ensure!(found.len() == 1, "unexpected restored file count");
    ensure!(found[0].file_name().is_some_and(|n| n == "payload.bin"), "wrong file");
    ensure!(std::fs::read(&found[0])? == expected, "restored bytes differ");
    Inventory::capture(found[0].parent().context("missing payload parent")?)
}

fn main() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let repo = root.join("repository");
    let source = root.join("source");
    std::fs::create_dir(&source)?;
    let first = b"rustic produced fixture\0\xff";
    let second = b"restic produced fixture\0\xfe";
    std::fs::write(source.join("payload.bin"), first)?;
    let first_inventory = Inventory::capture(&source)?;
    let repository_id = "0123456789abcdef0123456789abcdef";
    // Public, disposable fixture password; never a production credential.
    let password = "rbq-disposable-test-only";
    restic(&repo, password, &["init"])?;
    let mut native = RusticLocal {
        repository: repo.clone(),
        credentials: Credentials::Password(password.into()),
    };
    let observed = backup_observed(&mut native, &source, "native")?;
    restic(&repo, password, &["check", "--read-data"])?;
    let dest = root.join("restic-restore");
    std::fs::create_dir(&dest)?;
    restic(&repo, password, &["restore", &observed.snapshot_id, "--target",
        dest.to_str().context("fixture path")?])?;
    let actual = verify_fixture(&dest, first)?;
    let first_receipt = compare(&first_inventory, &actual, EngineKind::ResticCli,
        repository_id, &observed.snapshot_id)?;
    ensure!(first_receipt.matched, "independent comparison failed");

    std::fs::write(source.join("payload.bin"), second)?;
    let second_inventory = Inventory::capture(&source)?;
    let raw = restic(&repo, password, &["--json", "backup", "--tag", "fallback",
        source.to_str().context("fixture source")?])?;
    let mut id = None;
    for line in raw.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let value: serde_json::Value = serde_json::from_slice(line)?;
        if value["message_type"] == "summary" {
            id = value["snapshot_id"].as_str().map(str::to_owned);
        }
    }
    let prefix = id.context("restic omitted snapshot identity")?;
    rebsync_core::backup::validate_snapshot_prefix(&prefix)?;
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&restic(
        &repo, password, &["snapshots", "--json", &prefix])?)?;
    ensure!(rows.len() == 1, "snapshot prefix ambiguous");
    let exact = rows[0]["id"].as_str().context("snapshot id")?;
    validate_snapshot_id(exact)?;
    ensure!(exact.starts_with(&prefix), "snapshot prefix mismatch");
    std::fs::remove_dir_all(&source)?;
    let dest = root.join("rustic-restore");
    std::fs::create_dir(&dest)?;
    native.observe_snapshot(&source, exact)?;
    native.restore_into_empty(exact, &dest)?;
    let actual = verify_fixture(&dest, second)?;
    let second_receipt = compare(&second_inventory, &actual, EngineKind::RusticNative,
        repository_id, exact)?;
    ensure!(second_receipt.matched, "independent comparison failed");
    println!("{}", serde_json::to_string(&first_receipt)?);
    println!("{}", serde_json::to_string(&second_receipt)?);
    println!("Rustic -> Restic check/restore and Restic -> Rustic restore matched exact fixture bytes");
    Ok(())
}
