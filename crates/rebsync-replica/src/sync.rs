use crate::*;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PeerState {
    InSync,
    Behind,
    Ahead,
    Diverged,
    Unreachable { last_good_at: Option<String> },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub schema: String,
    pub sequence: u64,
    pub peer: String,
    pub state: PeerState,
    pub last_good_at: Option<String>,
    /// Last completely verified and appended batch, not a snapshot watermark.
    pub pulled_after: Option<String>,
    pub pushed_after: Option<String>,
}
/// Dedicated local metadata directory, never pass this store as a replica peer.
/// Each checkpoint is an immutable JSON object addressed by its byte digest.
pub struct Checkpoints {
    local: LocalReplica,
}
impl Checkpoints {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            local: LocalReplica::open(path)?,
        })
    }
    fn load(&self, peer: &str) -> Result<Option<Checkpoint>> {
        let prefix = format!("peers/{peer}/");
        let entries = inventory(&self.local)?;
        let mut latest: Option<Checkpoint> = None;
        for (key, meta) in entries.into_iter().filter(|(k, _)| k.starts_with(&prefix)) {
            let bytes = self.local.read(&key)?;
            meta.verify(&bytes)?;
            let c: Checkpoint = serde_json::from_slice(&bytes).map_err(|_| Failure::Integrity)?;
            ensure!(
                c.schema == "rbq.replica-checkpoint.v1"
                    && c.peer == peer
                    && key == format!("{prefix}{:020}/{}", c.sequence, sha256_hex(&bytes)),
                Failure::Integrity
            );
            if let Some(previous) = &latest {
                ensure!(c.sequence > previous.sequence, Failure::Conflict);
            }
            latest = Some(c);
        }
        Ok(latest)
    }
    fn save(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        checkpoint.sequence = checkpoint.sequence.checked_add(1).ok_or(Failure::Local)?;
        let bytes = serde_json::to_vec(checkpoint).map_err(|_| Failure::Local)?;
        self.local.append(
            &format!(
                "peers/{}/{:020}/{}",
                checkpoint.peer,
                checkpoint.sequence,
                sha256_hex(&bytes)
            ),
            &bytes,
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub attempts: u8,
    pub initial_delay: Duration,
}
impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 3,
            initial_delay: Duration::from_millis(100),
        }
    }
}
#[derive(Debug)]
pub struct SyncReport {
    pub before: PeerState,
    pub after: PeerState,
    pub pulled: usize,
    pub pushed: usize,
}

/// One caller per peer/checkpoint namespace. Hosts may own any number of Peers.
/// Enrollment ID must identify both endpoints and their authorization scope.
pub struct Peer<'a> {
    local: &'a dyn Replica,
    remote: &'a dyn Replica,
    checkpoints: &'a Checkpoints,
    checkpoint: Checkpoint,
    retry: RetryPolicy,
}
type Inventory = BTreeMap<String, ObjectInfo>;
impl<'a> Peer<'a> {
    pub fn new(
        id: &str,
        local: &'a dyn Replica,
        remote: &'a dyn Replica,
        checkpoints: &'a Checkpoints,
        retry: RetryPolicy,
    ) -> Result<Self> {
        ensure!(
            !id.is_empty()
                && (1..=5).contains(&retry.attempts)
                && retry.initial_delay <= Duration::from_secs(2),
            Failure::Protocol
        );
        let peer = sha256_hex(id.as_bytes());
        let checkpoint = checkpoints.load(&peer)?.unwrap_or(Checkpoint {
            schema: "rbq.replica-checkpoint.v1".into(),
            sequence: 0,
            peer,
            state: PeerState::Unreachable { last_good_at: None },
            last_good_at: None,
            pulled_after: None,
            pushed_after: None,
        });
        Ok(Self {
            local,
            remote,
            checkpoints,
            checkpoint,
            retry,
        })
    }
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }
    pub fn state(&self) -> &PeerState {
        &self.checkpoint.state
    }
    fn attempt<T>(&self, mut operation: impl FnMut() -> Result<T>) -> Result<T> {
        for i in 0..self.retry.attempts {
            match operation() {
                Err(e)
                    if e.downcast_ref::<Failure>() == Some(&Failure::Unreachable)
                        && i + 1 < self.retry.attempts =>
                {
                    std::thread::sleep(self.retry.initial_delay * (1 << i));
                }
                outcome => return outcome,
            }
        }
        unreachable!()
    }
    fn failed<T>(&mut self, error: anyhow::Error) -> Result<T> {
        if error.downcast_ref::<Failure>() == Some(&Failure::Unreachable) {
            self.checkpoint.state = PeerState::Unreachable {
                last_good_at: self.checkpoint.last_good_at.clone(),
            };
        } else {
            self.checkpoint.state = PeerState::Diverged;
        }
        self.checkpoints.save(&mut self.checkpoint)?;
        Err(error)
    }
    /// Read-only comparison. Never treats an unreachable listing as empty.
    pub fn status(&mut self) -> Result<PeerState> {
        match self.compare() {
            Ok((_, _, state)) => {
                self.checkpoint.state = state.clone();
                self.checkpoint.last_good_at = Some(utc());
                self.checkpoints.save(&mut self.checkpoint)?;
                Ok(state)
            }
            Err(e) => self.failed(e),
        }
    }
    fn compare(&self) -> Result<(Inventory, Inventory, PeerState)> {
        self.local.describe()?;
        self.attempt(|| self.remote.describe())?;
        let local = inventory(self.local)?;
        let remote = self.attempt(|| inventory(self.remote))?;
        let mut ahead = false;
        let mut behind = false;
        let mut conflict = false;
        for (key, value) in &local {
            match remote.get(key) {
                None => ahead = true,
                Some(other)
                    if value.sha256 != other.sha256 || value.size_bytes != other.size_bytes =>
                {
                    conflict = true
                }
                _ => {}
            }
        }
        for key in remote.keys() {
            if !local.contains_key(key) {
                behind = true;
            }
        }
        let state = match (ahead, behind, conflict) {
            (_, _, true) | (true, true, _) => PeerState::Diverged,
            (true, false, _) => PeerState::Ahead,
            (false, true, _) => PeerState::Behind,
            _ => PeerState::InSync,
        };
        Ok((local, remote, state))
    }
    pub fn sync(&mut self) -> Result<SyncReport> {
        match self.sync_inner() {
            Ok(report) => Ok(report),
            Err(e) => self.failed(e),
        }
    }
    fn sync_inner(&mut self) -> Result<SyncReport> {
        let (local, remote, before) = self.compare()?;
        // Preflight immutable conflicts before transferring either direction.
        for (key, left) in &local {
            if let Some(right) = remote.get(key) {
                ensure!(
                    left.sha256 == right.sha256 && left.size_bytes == right.size_bytes,
                    Failure::Conflict
                );
            }
        }
        let pull: Vec<_> = remote
            .values()
            .filter(|o| !local.contains_key(&o.key))
            .cloned()
            .collect();
        let push: Vec<_> = local
            .values()
            .filter(|o| !remote.contains_key(&o.key))
            .cloned()
            .collect();
        ensure!(pull.is_empty() || self.local.writable(), Failure::ReadOnly);
        ensure!(push.is_empty() || self.remote.writable(), Failure::ReadOnly);
        self.checkpoint.state = before.clone();
        self.checkpoint.pulled_after = None;
        self.checkpoint.pushed_after = None;
        self.checkpoints.save(&mut self.checkpoint)?;
        // Only missing objects are transferred. Matching entries are inventory
        // observations, not claims that remote physical retention was audited.
        self.transfer(&pull, true)?;
        self.transfer(&push, false)?;
        // Concurrent appends may leave us ahead/behind. Never claim a snapshot.
        let (_, _, after) = self.compare()?;
        self.checkpoint.state = after.clone();
        self.checkpoint.last_good_at = Some(utc());
        self.checkpoints.save(&mut self.checkpoint)?;
        Ok(SyncReport {
            before,
            after,
            pulled: pull.len(),
            pushed: push.len(),
        })
    }
    fn transfer(&mut self, entries: &[ObjectInfo], pulling: bool) -> Result<()> {
        // Eight maximum-size objects fit comfortably inside a 4 MiB base64 pack.
        for batch in entries.chunks(8) {
            let keys: Vec<_> = batch.iter().map(|o| o.key.clone()).collect();
            let source = if pulling { self.remote } else { self.local };
            let destination = if pulling { self.local } else { self.remote };
            let objects = self.attempt(|| source.read_many(&keys))?;
            ensure!(objects.len() == batch.len(), Failure::Protocol);
            for (meta, object) in batch.iter().zip(&objects) {
                ensure!(meta.key == object.key, Failure::Protocol);
                meta.verify(&object.bytes)?;
            }
            self.attempt(|| destination.append_many(&objects))?;
            let cursor = batch.last().map(|o| o.key.clone());
            if pulling {
                self.checkpoint.pulled_after = cursor;
            } else {
                self.checkpoint.pushed_after = cursor;
            }
            self.checkpoints.save(&mut self.checkpoint)?;
        }
        Ok(())
    }
}
