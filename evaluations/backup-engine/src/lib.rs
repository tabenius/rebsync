//! Native Rustic adapter; no subprocess required by this library.
use anyhow::{Context, Result, ensure};
use rebsync_core::backup::{
    BackupEngine, EngineKind, SnapshotObservation, require_empty_destination, validate_snapshot_id,
};
use rustic_backend::BackendOptions;
use rustic_core::{
    BackupOptions, Credentials, LocalDestination, LsOptions, PathList, Repository,
    RepositoryOptions, RestoreOptions, SnapshotOptions,
};
use std::path::{Path, PathBuf};

pub struct RusticLocal {
    pub repository: PathBuf,
    pub credentials: Credentials,
}

impl RusticLocal {
    pub fn backends(&self) -> Result<rustic_core::RepositoryBackends> {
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


/// The host enrolls a single immutable file in an exact snapshot. It does not
/// accept paths, repository addresses or credentials from the stream client.
pub struct SnapshotFile {
    repo: Repository<rustic_core::IndexedFullStatus>,
    file: rustic_core::vfs::OpenFile,
    size: u64,
}

impl SnapshotFile {
    pub fn open(native: &RusticLocal, snapshot: &str, path: &str) -> Result<Self> {
        validate_snapshot_id(snapshot)?;
        ensure!(
            !path.is_empty() && path.len() <= 4096
                && path.split('/').all(|s| !s.is_empty() && s != "." && s != ".."
                    && !s.contains(['\\', ':']) && !s.chars().any(char::is_control)),
            "expected a relative snapshot path"
        );
        let repo = Repository::new(&RepositoryOptions::default(), &native.backends()?)?
            .open(&native.credentials)?
            .to_indexed()?;
        let snap = repo.get_snapshot_from_str(snapshot, |_| true)?;
        ensure!(snap.id.to_hex().as_str() == snapshot, "snapshot mismatch");
        let node = repo.node_from_snapshot_and_path(&snap, path)?;
        ensure!(node.is_file(), "only regular files can be streamed");
        let size = node.meta.size;
        let file = repo.open_file(&node)?;
        Ok(Self { repo, file, size })
    }
}

impl rbq_stream_wire::Source for SnapshotFile {
    fn size(&self) -> u64 { self.size }

    fn read_at(&mut self, offset: u64, length: usize) -> std::io::Result<Vec<u8>> {
        let offset = usize::try_from(offset).map_err(std::io::Error::other)?;
        self.repo.read_file_at(&self.file, offset, length)
            .map(|bytes| bytes.to_vec())
            .map_err(|_| std::io::Error::other("snapshot read failed"))
    }
}
