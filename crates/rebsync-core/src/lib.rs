//! Preservation-first orchestration. No terminal I/O belongs in this crate.
pub use chrono;
pub mod agenda;
#[cfg(feature = "peer-http")]
pub mod artifacts;
pub mod backup;
pub mod binaries;
pub mod blob;
pub mod cas;
pub mod config;
pub mod credentials;
#[cfg(feature = "peer-http")]
pub mod dash_pairing;
#[cfg(feature = "storage-object-store")]
pub mod drive;
pub mod evacuation;
pub mod frog;
pub mod gift;
pub mod gitlayer;
pub mod inventory;
pub mod journal;
pub mod layer;
pub mod migration;
pub mod mneme;
#[cfg(feature = "peer-transport")]
pub mod overlay;
pub mod pack;
pub mod peer;
pub mod phone;
pub mod placement;
#[cfg(feature = "peer-http")]
mod private_http;
#[cfg(feature = "peer-http")]
pub use private_http::{Unauthorized, is_unauthorized};
pub mod process;
pub mod rbq_contract;
pub mod receipt;
pub mod recovery;
pub mod repo_registry;
#[cfg(feature = "peer-http")]
pub mod repository;
#[cfg(feature = "peer-http")]
pub mod repository_sync;
#[cfg(feature = "serve")]
pub mod restic_rest;
#[cfg(feature = "serve")]
pub mod serve;
pub mod status;
pub mod storage;
pub mod sync;
#[cfg(all(unix, feature = "term"))]
pub mod term;
pub mod transfer;
#[cfg(feature = "peer-transport")]
pub mod transport;
#[cfg(feature = "unit-core")]
pub mod unit;
pub mod wire;

pub use config::{Config, ConfigOverrides, EffectiveConfig, load_config};
pub use inventory::{Inventory, Repository, discover};
#[cfg(feature = "storage-object-store")]
pub use storage::FsObjectStorage;
pub use storage::{
    MAX_KEY_BYTES, ObjectKey, ObjectMeta, ObjectStorage, PutOutcome, StorageCapabilities,
    StorageError,
};
pub use sync::{RunOptions, RunSummary, run};
