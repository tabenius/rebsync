//! Native credential stores; the portable model lives in
//! `rebsync_core::credentials`.
pub use rebsync_core::credentials::*;

#[cfg(all(feature = "secret-service", target_os = "linux"))]
pub mod secret_service;

#[cfg(feature = "openbao")]
pub mod openbao;
