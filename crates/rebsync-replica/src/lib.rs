//! Offline-first immutable repository replication. No daemon or network work on open.
use anyhow::{Result, bail, ensure};
use rebsync_core::{rbq_contract::*, storage::ObjectStorage, wire::sha256_hex};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path};
pub mod codec;
mod http;
mod sync;
pub use http::{HttpReplica, Token};
pub use sync::{Checkpoint, Checkpoints, Peer, PeerState, RetryPolicy, SyncReport};

pub const MAX_KEYS: usize = 100_000;
pub const MAX_PACK_BYTES: usize = 4 * 1024 * 1024;
pub const PACK_CAPABILITY: &str = "rbq.replica-pack.v1";

/// Errors contain no server text, credentials, object keys or payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Unauthorized,
    Missing,
    Unreachable,
    Conflict,
    Integrity,
    Protocol,
    ReadOnly,
    Local,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unauthorized => "replica access denied",
            Self::Missing => "replica object unavailable",
            Self::Unreachable => "replica unreachable",
            Self::Conflict => "immutable key conflict",
            Self::Integrity => "object integrity mismatch",
            Self::Protocol => "invalid replica protocol",
            Self::ReadOnly => "replica is observe-only",
            Self::Local => "local replica operation failed",
        })
    }
}
impl std::error::Error for Failure {}
pub(crate) fn key(key: &str) -> Result<ObjectKey> {
    ObjectKey::parse(key).map_err(|_| Failure::Protocol.into())
}
pub(crate) fn digest_valid(d: &str) -> bool {
    d.len() == 64
        && d.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn utc() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObjectInfo {
    pub key: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at: String,
}
impl ObjectInfo {
    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        key(&self.key)?;
        ensure!(
            bytes.len() <= MAX_OBJECT_BYTES
                && bytes.len() as u64 == self.size_bytes
                && digest_valid(&self.sha256)
                && sha256_hex(bytes) == self.sha256,
            Failure::Integrity
        );
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page {
    pub objects: Vec<ObjectInfo>,
    pub next_after: Option<String>,
}
#[derive(Debug, Clone, Default)]
pub struct Capabilities {
    pub packs: bool,
    pub zstd: bool,
    pub gzip: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub key: String,
    pub bytes: Vec<u8>,
}

/// Capabilities are transport features, never authorization. Hosts enroll scoped
/// replicas. `writable` MUST be false for observe-only instances.
pub trait Replica {
    fn describe(&self) -> Result<Capabilities>;
    fn list(&self, after: Option<&str>, limit: usize) -> Result<Page>;
    fn read(&self, key: &str) -> Result<Vec<u8>>;
    fn append(&self, key: &str, bytes: &[u8]) -> Result<()>;
    fn writable(&self) -> bool;
    fn read_many(&self, keys: &[String]) -> Result<Vec<Object>> {
        keys.iter()
            .map(|key| {
                Ok(Object {
                    key: key.clone(),
                    bytes: self.read(key)?,
                })
            })
            .collect()
    }
    fn append_many(&self, objects: &[Object]) -> Result<()> {
        for object in objects {
            self.append(&object.key, &object.bytes)?;
        }
        Ok(())
    }
}

// TODO(WS1): use rbq_piece_store::Repository. Reuse the existing native store,
// core keys and hashing; never duplicate CAS, recipes or binding semantics.
pub struct LocalReplica {
    store: rbq_native::storage::FsObjectStorage,
    writable: bool,
}
impl LocalReplica {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let store = rbq_native::storage::FsObjectStorage::open(root).map_err(|_| Failure::Local)?;
        ensure!(
            store.capabilities().atomic_create_if_absent
                && store.capabilities().owner_only_permissions,
            Failure::Local
        );
        Ok(Self {
            store,
            writable: true,
        })
    }
    pub fn observe(root: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            store: rbq_native::storage::FsObjectStorage::open_read_only(root)
                .map_err(|_| Failure::Local)?,
            writable: false,
        })
    }
}
impl Replica for LocalReplica {
    fn describe(&self) -> Result<Capabilities> {
        Ok(Capabilities::default())
    }
    fn writable(&self) -> bool {
        self.writable
    }
    fn list(&self, after: Option<&str>, limit: usize) -> Result<Page> {
        ensure!((1..=LIST_LIMIT_MAX).contains(&limit), Failure::Protocol);
        if let Some(after) = after {
            key(after)?;
        }
        let mut metas = self
            .store
            .list_prefix("", MAX_KEYS + 1)
            .map_err(|_| Failure::Local)?;
        ensure!(metas.len() <= MAX_KEYS, Failure::Protocol);
        metas.sort_by(|a, b| a.key.cmp(&b.key));
        let mut objects = Vec::new();
        for meta in metas
            .into_iter()
            .filter(|m| after.is_none_or(|a| m.key.as_str() > a))
            .take(limit + 1)
        {
            let bytes = self.read(&meta.key)?;
            objects.push(ObjectInfo {
                key: meta.key,
                sha256: sha256_hex(&bytes),
                size_bytes: bytes.len() as u64,
                created_at: meta.last_modified.ok_or(Failure::Local)?.to_rfc3339(),
            });
        }
        let next_after = if objects.len() > limit {
            objects.pop();
            objects.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok(Page {
            objects,
            next_after,
        })
    }
    fn read(&self, name: &str) -> Result<Vec<u8>> {
        let k = key(name)?;
        let meta = self.store.head(&k).map_err(|_| Failure::Local)?;
        ensure!(meta.size <= MAX_OBJECT_BYTES as u64, Failure::Integrity);
        let bytes = self
            .store
            .get_range(&k, 0..meta.size)
            .map_err(|_| Failure::Local)?;
        ensure!(bytes.len() as u64 == meta.size, Failure::Integrity);
        Ok(bytes)
    }
    fn append(&self, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(self.writable, Failure::ReadOnly);
        let k = key(name)?;
        ensure!(bytes.len() <= MAX_OBJECT_BYTES, Failure::Protocol);
        self.store
            .put_if_absent(&k, bytes)
            .map_err(|_| Failure::Local)?;
        ensure!(self.read(name)? == bytes, Failure::Conflict);
        Ok(())
    }
}

pub(crate) fn inventory(replica: &dyn Replica) -> Result<BTreeMap<String, ObjectInfo>> {
    let mut result = BTreeMap::new();
    let mut after: Option<String> = None;
    loop {
        let page = replica.list(after.as_deref(), LIST_LIMIT_MAX)?;
        ensure!(page.objects.len() <= LIST_LIMIT_MAX, Failure::Protocol);
        let mut previous = after.clone();
        for object in page.objects {
            key(&object.key)?;
            ensure!(
                digest_valid(&object.sha256)
                    && object.size_bytes <= MAX_OBJECT_BYTES as u64
                    && previous.as_ref().is_none_or(|p| p < &object.key),
                Failure::Protocol
            );
            previous = Some(object.key.clone());
            result.insert(object.key.clone(), object);
            ensure!(result.len() <= MAX_KEYS, Failure::Protocol);
        }
        match page.next_after {
            None => return Ok(result),
            Some(next) if Some(&next) == previous.as_ref() && Some(&next) != after.as_ref() => {
                after = Some(next)
            }
            _ => bail!(Failure::Protocol),
        }
    }
}

// WS1 logical bytes are the transfer boundary. Never ship .rbqo headers,
// compressed physical records, private checkpoints or filesystem paths.
impl Replica for rbq_piece_store::LocalRepository {
    fn describe(&self) -> Result<Capabilities> {
        rbq_piece_store::Repository::describe(self)?;
        Ok(Capabilities::default())
    }
    fn writable(&self) -> bool {
        !self.is_observe_only()
    }
    fn list(&self, after: Option<&str>, limit: usize) -> Result<Page> {
        let page = rbq_piece_store::Repository::list(self, "", after, limit)?;
        Ok(Page {
            objects: page
                .objects
                .into_iter()
                .map(|o| ObjectInfo {
                    key: o.key,
                    sha256: o.sha256,
                    size_bytes: o.size_bytes,
                    created_at: o.created_at.to_rfc3339(),
                })
                .collect(),
            next_after: page.next_after,
        })
    }
    fn read(&self, key: &str) -> Result<Vec<u8>> {
        Ok(rbq_piece_store::Repository::read(self, key)?)
    }
    fn append(&self, key: &str, bytes: &[u8]) -> Result<()> {
        ensure!(self.writable(), Failure::ReadOnly);
        rbq_piece_store::Repository::append(self, key, bytes, &sha256_hex(bytes))?;
        ensure!(self.read(key)? == bytes, Failure::Integrity);
        Ok(())
    }
}
