//! Offline, immutable Pieces storage. Authorization belongs to the host.
mod pieces;
mod repository;
pub mod representation;
pub use pieces::*;
pub use repository::*;

/// Errors deliberately contain no caller-provided bytes, paths, or credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    TooLarge,
    NotFound,
    Conflict,
    Corrupt,
    Unreachable,
    ObserveOnly,
    Secret,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid input",
            Self::TooLarge => "size limit exceeded",
            Self::NotFound => "object not found",
            Self::Conflict => "immutable key conflict",
            Self::Corrupt => "integrity verification failed",
            Self::Unreachable => "local repository unreachable",
            Self::ObserveOnly => "repository is observe-only",
            Self::Secret => "credential rejected [REDACTED]",
        })
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}
pub(crate) fn no_secret(bytes: &[u8]) -> Result<()> {
    if bytes.windows(4).any(|w| w == b"rbm_" || w == b"rbs_") {
        Err(Error::Secret)
    } else {
        Ok(())
    }
}
