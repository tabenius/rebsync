//! Local-first host HTTP adapter. No cloud dependency or inbound cloud control.
mod auth;
pub mod chain;
mod http;
pub use auth::{Credential, Grant};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chain::{Entry, canonical, entry_key, hash};
pub use http::{bind, router, serve};
use rebsync_core::{
    rbq_contract::*,
    storage::{ObjectStorage, PutOutcome, StorageError},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::{Arc, Mutex},
};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unauthorized,
    Forbidden,
    ObserveOnly,
    NotFound,
    InvalidRequest,
    InvalidEntry,
    DigestMismatch,
    MissingParent,
    SequenceConflict,
    ImmutableConflict,
    TooLarge,
    UnsupportedEncoding,
    Encoding,
    Credential,
    SecretMaterial,
    StorageUnavailable,
    NonLoopback,
    CursorExpired,
    Configuration,
}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::ObserveOnly => "observe_only",
            Self::NotFound => "not_found",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidEntry => "invalid_entry",
            Self::DigestMismatch => "digest_mismatch",
            Self::MissingParent => "incomplete_missing_parent",
            Self::SequenceConflict => "sequence_conflict",
            Self::ImmutableConflict => "immutable_conflict",
            Self::TooLarge => "too_large",
            Self::UnsupportedEncoding => "unsupported_encoding",
            Self::Encoding => "invalid_encoding",
            Self::Credential => "credential_unavailable",
            Self::SecretMaterial => "secret_material_refused",
            Self::StorageUnavailable => "storage_unavailable",
            Self::NonLoopback => "non_loopback_refused",
            Self::CursorExpired => "cursor_expired",
            Self::Configuration => "invalid_configuration",
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden | Self::ObserveOnly => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MissingParent
            | Self::SequenceConflict
            | Self::ImmutableConflict
            | Self::CursorExpired => StatusCode::CONFLICT,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedEncoding => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::StorageUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::BAD_REQUEST,
        };
        (status, Json(json!({"error":self.code()}))).into_response()
    }
}
impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        match e {
            StorageError::NotFound(_) => Self::NotFound,
            StorageError::InvalidKey(_) => Self::InvalidRequest,
            _ => Self::StorageUnavailable,
        }
    }
}
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstanceType {
    Rebekah,
    Detcordon,
    WpGatekeeper,
}
pub struct Instance {
    pub id: String,
    pub kind: InstanceType,
    pub observe_only: bool,
    pub store: Arc<dyn ObjectStorage>,
}
struct Replica {
    instance: Instance,
    entries: Vec<Entry>,
}
#[derive(Clone, Serialize)]
pub struct CloudStatus {
    pub state: &'static str,
    pub last_good_at: Option<chrono::DateTime<chrono::Utc>>,
}
struct Inner {
    replicas: BTreeMap<String, Replica>,
    cloud: CloudStatus,
}
pub struct Supervisor {
    host: Credential,
    grants: Vec<Grant>,
    inner: Mutex<Inner>,
    epoch: String,
}
impl Supervisor {
    /// Must be constructed outside an async runtime when using FsObjectStorage.
    /// The configured stores are exclusively owned by this host process.
    pub fn new(
        host: Credential,
        grants: Vec<Grant>,
        instances: Vec<Instance>,
    ) -> Result<Arc<Self>> {
        let mut replicas = BTreeMap::new();
        for instance in instances {
            if !valid_endpoint_id(&instance.id)
                || replicas.contains_key(&instance.id)
                || (!instance.observe_only
                    && !instance.store.capabilities().atomic_create_if_absent)
            {
                return Err(Error::Configuration);
            }
            let mut entries = Vec::new();
            for meta in instance.store.list_prefix("chain/", 0)? {
                if meta.size > MAX_OBJECT_BYTES as u64 {
                    return Err(Error::TooLarge);
                }
                let bytes = instance.store.get(&ObjectKey::parse(&meta.key)?)?;
                auth::reject_secrets(&bytes)?;
                let entry: Entry =
                    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidEntry)?;
                entry.verify()?;
                auth::reject_secrets(&canonical(&entry.value())?)?;
                if entry_key(&entry) != meta.key {
                    return Err(Error::InvalidEntry);
                }
                entries.push(entry);
            }
            entries.sort_by(|a, b| (a.lamport, &a.digest).cmp(&(b.lamport, &b.digest)));
            for (i, e) in entries.iter().enumerate() {
                e.verify_parents(&entries[..i])?;
            }
            replicas.insert(instance.id.clone(), Replica { instance, entries });
        }
        if grants.iter().any(|g| !replicas.contains_key(&g.instance)) {
            return Err(Error::Configuration);
        }
        let mut epoch = [0; 16];
        getrandom::getrandom(&mut epoch).map_err(|_| Error::Configuration)?;
        Ok(Arc::new(Self {
            host,
            grants,
            inner: Mutex::new(Inner {
                replicas,
                cloud: CloudStatus {
                    state: "unreachable",
                    last_good_at: None,
                },
            }),
            epoch: hash(&epoch),
        }))
    }
    fn authorize(&self, token: &str, instance: &str, write: bool) -> Result<()> {
        if self.host.matches(token) {
            return Ok(());
        }
        if self
            .grants
            .iter()
            .any(|g| g.credential.matches(token) && g.instance == instance && (!write || g.write))
        {
            return Ok(());
        }
        if self.grants.iter().any(|g| g.credential.matches(token)) {
            Err(Error::Forbidden)
        } else {
            Err(Error::Unauthorized)
        }
    }
    fn allowed_instances(&self, token: &str) -> Result<BTreeSet<String>> {
        let inner = self.inner.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.host.matches(token) {
            return Ok(inner.replicas.keys().cloned().collect());
        }
        let allowed: BTreeSet<_> = self
            .grants
            .iter()
            .filter(|g| g.credential.matches(token))
            .map(|g| g.instance.clone())
            .collect();
        if allowed.is_empty() {
            Err(Error::Unauthorized)
        } else {
            Ok(allowed)
        }
    }
    /// TODO(WS2): connect an outbound Replica worker here. Failure preserves the
    /// last successful timestamp and never changes local availability.
    pub fn cloud_result(&self, success: bool, at: chrono::DateTime<chrono::Utc>) -> Result<()> {
        let mut inner = self.inner.lock().map_err(|_| Error::StorageUnavailable)?;
        inner.cloud.state = if success { "reachable" } else { "unreachable" };
        if success {
            inner.cloud.last_good_at = Some(at);
        }
        Ok(())
    }
    fn status(&self, token: &str) -> Result<Value> {
        let allowed = self.allowed_instances(token)?;
        let inner = self.inner.lock().map_err(|_| Error::StorageUnavailable)?;
        let instances: Vec<_> = inner.replicas.iter().filter(|(id,_)| allowed.contains(*id)).map(|(id,r)| {
            let available = r.instance.store.list_prefix("",1).is_ok();
            json!({"id":id,"type":r.instance.kind,"observe_only":is_observe_only(&r.instance),"replica":if available {"local"} else {"unreachable"},"entries":r.entries.len()})
        }).collect();
        Ok(json!({"instances":instances,"cloud":inner.cloud}))
    }
    fn append(&self, id: &str, key: &str, bytes: &[u8]) -> Result<Value> {
        if bytes.len() > MAX_OBJECT_BYTES {
            return Err(Error::TooLarge);
        }
        let key = ObjectKey::parse(key)?;
        auth::reject_secrets(bytes)?;
        if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
            auth::reject_secrets(&canonical(&v)?)?;
        }
        let mut inner = self.inner.lock().map_err(|_| Error::StorageUnavailable)?;
        let r = inner.replicas.get_mut(id).ok_or(Error::NotFound)?;
        if is_observe_only(&r.instance) {
            return Err(Error::ObserveOnly);
        }
        let entry = if key.as_str().starts_with("chain/") {
            let entry: Entry = serde_json::from_slice(bytes).map_err(|_| Error::InvalidEntry)?;
            entry.verify()?;
            if entry_key(&entry) != key.as_str() {
                return Err(Error::InvalidEntry);
            }
            if !r.entries.iter().any(|e| e.digest == entry.digest) {
                entry.verify_parents(&r.entries)?;
            }
            Some(entry)
        } else {
            None
        };
        let created = match r.instance.store.put_if_absent(&key, bytes)? {
            PutOutcome::Created(_) => true,
            PutOutcome::AlreadyExists(_) => {
                if r.instance.store.get(&key)? != bytes {
                    return Err(Error::ImmutableConflict);
                }
                false
            }
        };
        if let Some(entry) = entry
            && !r.entries.iter().any(|e| e.digest == entry.digest)
        {
            r.entries.push(entry);
        }
        Ok(
            json!({"key":key.as_str(),"sha256":hash(bytes),"size_bytes":bytes.len(),"created":created}),
        )
    }
    fn events(&self, id: &str, topic: &str, since: Option<&str>) -> Result<(Vec<Entry>, usize)> {
        let inner = self.inner.lock().map_err(|_| Error::StorageUnavailable)?;
        let r = inner.replicas.get(id).ok_or(Error::NotFound)?;
        let entries: Vec<_> = r
            .entries
            .iter()
            .filter(|e| e.topic == topic)
            .cloned()
            .collect();
        let start = if let Some(cursor) = since {
            let (prefix, n) = cursor.rsplit_once(':').ok_or(Error::CursorExpired)?;
            if prefix != self.cursor_prefix(id, topic) {
                return Err(Error::CursorExpired);
            }
            n.parse::<usize>().map_err(|_| Error::CursorExpired)?
        } else {
            0
        };
        if start > entries.len() {
            return Err(Error::CursorExpired);
        }
        // Bound each emitted batch; no broadcast queue can silently lose entries.
        let end = (start + 64).min(entries.len());
        Ok((entries[start..end].to_vec(), end))
    }
    fn cursor_prefix(&self, id: &str, topic: &str) -> String {
        hash(format!("{}:{id}:{topic}", self.epoch).as_bytes())
    }
    fn cursor(&self, id: &str, topic: &str, n: usize) -> String {
        format!("{}:{n}", self.cursor_prefix(id, topic))
    }
}
fn is_observe_only(i: &Instance) -> bool {
    i.observe_only || matches!(i.kind, InstanceType::Detcordon)
}
