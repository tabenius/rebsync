use crate::{Error, Result, chain::hash};
use rebsync_core::rbq_contract::valid_token;
use std::{fmt, io::Read, path::Path};

pub struct Credential(String);
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential([REDACTED])")
    }
}
impl fmt::Display for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
impl Credential {
    pub fn from_env(name: &str) -> Result<Self> {
        let token = std::env::var(name).map_err(|_| Error::Credential)?;
        Self::parse(&token)
    }
    pub fn from_file(path: &Path) -> Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path).map_err(|_| Error::Credential)?;
        let meta = file.metadata().map_err(|_| Error::Credential)?;
        if !meta.is_file() || meta.len() > 128 {
            return Err(Error::Credential);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // SAFETY: geteuid has no preconditions or memory effects.
            if meta.permissions().mode() & 0o777 != 0o600
                || meta.uid() != unsafe { libc::geteuid() }
            {
                return Err(Error::Credential);
            }
        }
        #[cfg(not(unix))]
        {
            return Err(Error::Credential);
        }
        let mut token = String::new();
        file.take(129)
            .read_to_string(&mut token)
            .map_err(|_| Error::Credential)?;
        Self::parse(token.trim_end_matches(['\r', '\n']))
    }
    /// For an embedding host's keystore adapter; never accept tokens in argv.
    pub fn parse(token: &str) -> Result<Self> {
        if !valid_token(token) {
            return Err(Error::Credential);
        }
        Ok(Self(hash(token.as_bytes())))
    }
    pub(crate) fn matches(&self, token: &str) -> bool {
        let candidate = hash(token.as_bytes());
        candidate
            .bytes()
            .zip(self.0.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}
/// Configured at startup by the host. No public token minting/control route.
#[derive(Debug)]
pub struct Grant {
    pub credential: Credential,
    pub instance: String,
    pub write: bool,
}
/// Fail closed on credential-shaped material, including JSON-escaped strings
/// after canonicalization. Opaque encrypted/sealed objects belong elsewhere.
pub(crate) fn reject_secrets(bytes: &[u8]) -> Result<()> {
    if bytes.windows(4).any(|w| w == b"rbm_" || w == b"rbs_") {
        return Err(Error::SecretMaterial);
    }
    Ok(())
}
