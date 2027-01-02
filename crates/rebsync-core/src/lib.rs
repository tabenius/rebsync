//! Portable preservation model: content addressing, placement, receipts,
//! blobs, transfer planning, evacuation, gift verification, storage traits
//! and repository discovery rules. No processes, sockets or native-only
//! crates: this crate builds for wasm32-wasip2 and wasm32-unknown-unknown.
//! The native host, rbq-native, does that I/O and re-exports this crate.
pub use chrono;
pub mod backup;
pub mod blob;
pub mod browser_api;
pub mod cas;
pub mod case_share;
pub mod ci_outputs;
pub mod context;
pub mod credentials;
pub mod evacuation;
pub mod gift;
pub mod migration;
pub mod pack;
pub mod peer_config;
pub mod piece_store;
pub mod placement;
pub mod rbq_contract;
pub mod receipt;
pub mod recovery;
pub mod repo_registry;
pub mod sealed_template;
pub mod seedling;
pub mod sessions;
pub mod storage;
pub mod transfer;
#[cfg(feature = "unit-core")]
pub mod unit;
pub mod wire;

pub use storage::{
    MAX_KEY_BYTES, ObjectKey, ObjectMeta, ObjectStorage, PutOutcome, StorageCapabilities,
    StorageError,
};
