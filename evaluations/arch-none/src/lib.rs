//! rebsync-core running as an arch-none component. Its only way out is the
//! `ragbaz:host` contract: object storage for CAS and entropy for getrandom.
//! The same build runs under wasmtime (composed with a provider such as the
//! null host) and in Node or a browser (transpiled by jco, JS host).
wit_bindgen::generate!({ path: "wit", world: "pilot", generate_all });

use ragbaz::host::{entropy, object_store as host, types::HostError};
use rebsync_core::{
    cas::Cas,
    storage::{
        MAX_KEY_BYTES, ObjectKey, ObjectMeta, ObjectStorage, PutOutcome, StorageCapabilities,
        StorageError,
    },
};
use std::ops::Range;

fn storage_error(error: HostError) -> StorageError {
    match error {
        HostError::Unavailable(m) => StorageError::Unavailable(m),
        HostError::Disconnected(m) => StorageError::Unavailable(format!("disconnected: {m}")),
        HostError::Denied(m) => StorageError::PermissionDenied(m),
        HostError::Invalid(m) => StorageError::InvalidKey(m),
        HostError::Failed(m) => StorageError::Backend(m),
    }
}

fn meta(m: host::ObjectMeta) -> ObjectMeta {
    ObjectMeta {
        key: m.key,
        size: m.size,
        last_modified: None,
        etag: None,
    }
}

/// `ObjectStorage` over the imported `ragbaz:host/object-store`.
struct HostStore;

impl ObjectStorage for HostStore {
    fn capabilities(&self) -> StorageCapabilities {
        let offered = host::capabilities().ok();
        StorageCapabilities {
            atomic_create_if_absent: offered.as_ref().is_some_and(|c| c.atomic_create_if_absent),
            owner_only_permissions: false,
            durable_publication: offered.as_ref().is_some_and(|c| c.durable_publication),
            range_reads: offered.as_ref().is_some_and(|c| c.range_reads),
            raw_prefix_listing: offered.is_some(),
            max_key_bytes: MAX_KEY_BYTES,
            transactions: false,
            maximum_object_bytes: None,
            encrypted_at_rest: false,
            independent_recovery: false,
            resumable: false,
        }
    }

    fn put(&self, key: &ObjectKey, data: &[u8]) -> Result<ObjectMeta, StorageError> {
        host::put(key.as_str(), data).map(meta).map_err(storage_error)
    }

    fn put_if_absent(&self, key: &ObjectKey, data: &[u8]) -> Result<PutOutcome, StorageError> {
        Ok(match host::put_if_absent(key.as_str(), data).map_err(storage_error)? {
            (true, m) => PutOutcome::Created(meta(m)),
            (false, m) => PutOutcome::AlreadyExists(meta(m)),
        })
    }

    fn get(&self, key: &ObjectKey) -> Result<Vec<u8>, StorageError> {
        host::get(key.as_str())
            .map_err(storage_error)?
            .ok_or_else(|| StorageError::NotFound(key.as_str().into()))
    }

    fn get_range(&self, key: &ObjectKey, range: Range<u64>) -> Result<Vec<u8>, StorageError> {
        host::get_range(key.as_str(), range.start, range.end)
            .map_err(storage_error)?
            .ok_or_else(|| StorageError::NotFound(key.as_str().into()))
    }

    fn head(&self, key: &ObjectKey) -> Result<ObjectMeta, StorageError> {
        host::head(key.as_str())
            .map_err(storage_error)?
            .map(meta)
            .ok_or_else(|| StorageError::NotFound(key.as_str().into()))
    }

    fn list_prefix(&self, prefix: &str, limit: usize) -> Result<Vec<ObjectMeta>, StorageError> {
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        Ok(host::list_prefix(prefix, limit)
            .map_err(storage_error)?
            .into_iter()
            .map(meta)
            .collect())
    }

    fn delete(&self, key: &ObjectKey) -> Result<(), StorageError> {
        match host::delete(key.as_str()).map_err(storage_error)? {
            true => Ok(()),
            false => Err(StorageError::NotFound(key.as_str().into())),
        }
    }
}

/// getrandom's custom backend: host entropy or an error, never a fallback.
fn host_getrandom(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    for chunk in buffer.chunks_mut(4096) {
        let bytes = entropy::secure_bytes(chunk.len() as u32)
            .map_err(|_| getrandom::Error::UNSUPPORTED)?;
        if bytes.len() != chunk.len() {
            return Err(getrandom::Error::UNSUPPORTED);
        }
        chunk.copy_from_slice(&bytes);
    }
    Ok(())
}
getrandom::register_custom_getrandom!(host_getrandom);

struct Pilot;

impl Guest for Pilot {
    fn cas_roundtrip(domain: String, data: Vec<u8>) -> Result<String, String> {
        // Report a missing store as such, not as a capability shortfall.
        host::capabilities().map_err(|e| storage_error(e).to_string())?;
        let store = HostStore;
        let cas = Cas::new(&store, &domain).map_err(|e| e.to_string())?;
        let put = cas.put(&data).map_err(|e| e.to_string())?;
        let read = cas.read_verified(&put.reference).map_err(|e| e.to_string())?;
        if read != data {
            return Err("verified read returned different bytes".into());
        }
        put.reference.key().map(|key| key.to_string()).map_err(|e| e.to_string())
    }

    fn nonce() -> Result<String, String> {
        let mut bytes = [0_u8; 16];
        getrandom::getrandom(&mut bytes).map_err(|e| format!("no entropy: {e}"))?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }
}

export!(Pilot);
