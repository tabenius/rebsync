//! Native host for rebsync-core. Core holds the portable model and rules and
//! builds for wasm; this crate performs the I/O a native box provides:
//! subprocesses (git, restic), sockets and HTTP, QUIC peers, the local
//! server and terminal, OS keyrings and the filesystem object store.
//!
//! It re-exports all of `rebsync_core`, so a native consumer depends on this
//! crate alone and portable paths (`rbq_native::cas`, ...) keep working.
pub use rebsync_core::*;

pub mod credentials;
pub mod repos;
pub mod storage;
#[cfg(feature = "unit-core")]
pub mod unit;
pub mod upstream;
pub mod wire;

pub mod agenda;
#[cfg(feature = "peer-http")]
pub mod artifacts;
pub mod binaries;
pub mod config;
pub mod context_host;
#[cfg(feature = "peer-http")]
pub mod dash_pairing;
#[cfg(feature = "storage-object-store")]
pub mod drive;
pub mod frog;
pub mod gitlayer;
pub mod inventory;
pub mod journal;
pub mod layer;
pub mod mneme;
#[cfg(feature = "peer-transport")]
pub mod overlay;
pub mod peer;
pub mod phone;
#[cfg(feature = "peer-http")]
mod private_http;
pub mod process;
#[cfg(feature = "peer-http")]
pub mod repository;
#[cfg(feature = "peer-http")]
pub mod repository_sync;
#[cfg(feature = "serve")]
pub mod restic_rest;
#[cfg(feature = "serve")]
pub mod serve;
pub mod status;
pub mod sync;
pub mod sync_explorer;
#[cfg(all(unix, feature = "term"))]
pub mod term;
#[cfg(feature = "peer-transport")]
pub mod transport;

pub use config::{Config, ConfigOverrides, EffectiveConfig, load_config};
pub use inventory::{Inventory, Repository, discover};
#[cfg(feature = "peer-http")]
pub use private_http::{Unauthorized, is_unauthorized};
#[cfg(feature = "storage-object-store")]
pub use storage::FsObjectStorage;
pub use sync::{RunOptions, RunSummary, run};
