//! OpenBao Transit as an opt-in [`Sealer`]: a wrapping key held by the fleet's
//! secret manager instead of the host's keyring.
//!
//! The credential files stay where [`FileStore`](super::files::FileStore) keeps
//! them; only the wrapping key is external. OpenBao sees ciphertext requests
//! and never the credential directory. Selecting this backend is explicit,
//! exactly like the Secret Service and headless backends: no default is
//! chosen, and an unreachable or sealed OpenBao is [`StoreError::Unavailable`]
//! or [`StoreError::Locked`], never a plaintext fallback.
//!
//! Seal/open use the Transit `encrypt`/`decrypt` endpoints. Transit only accepts
//! caller associated data for derived keys, and this adapter must not require a
//! particular key type, so it frames the associated data inside the plaintext
//! (`u32` big-endian length, the bytes, then the secret) and checks it after
//! decryption. A sealed value moved onto another entry therefore does not open,
//! the same guarantee the other sealers give.
//!
//! Transport is bounded: one request carries at most one credential, with a
//! fixed request timeout, no redirects, and no token in `Debug`, errors or logs.
//!
//! Configuration is read from the environment, matching the OpenBao CLI:
//!
//! - `BAO_ADDR` or `VAULT_ADDR` (required), `http://` or `https://`
//! - `BAO_TOKEN` or `VAULT_TOKEN` (required), or `BAO_TOKEN_FILE` /
//!   `VAULT_TOKEN_FILE` naming a file to read it from
//! - `BAO_NAMESPACE` or `VAULT_NAMESPACE` (optional, `X-Vault-Namespace`)
//! - `RBQ_OPENBAO_TRANSIT_MOUNT` (default `transit`)
//! - `RBQ_OPENBAO_TRANSIT_KEY` (default `rbq-credentials`)

use super::StoreError;
use super::files::Sealer;
use base64::Engine;
use serde_json::json;
use std::fmt;
use std::time::Duration;

/// Prefix of [`Sealer::id`]; the rest names the mount and key.
pub const SEALER_ID_PREFIX: &str = "openbao.transit.v1";
const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;
/// A Transit ciphertext is small; anything larger is not one.
const MAX_SEALED: usize = 64 * 1024;
const DEFAULT_MOUNT: &str = "transit";
const DEFAULT_KEY: &str = "rbq-credentials";
const MAX_TOKEN: u64 = 4096;
const TIMEOUT: Duration = Duration::from_secs(15);

/// What an [`OpenBaoSealer`] needs. No network access happens here.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenBaoConfig {
    /// Base address without a trailing slash, for example `https://bao:8200`.
    pub address: String,
    /// Bearer token. Never formatted; `Debug` redacts it.
    pub token: String,
    pub namespace: Option<String>,
    pub mount: String,
    pub key: String,
}

impl fmt::Debug for OpenBaoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoConfig")
            .field("address", &self.address)
            .field("token", &"[REDACTED]")
            .field("namespace", &self.namespace)
            .field("mount", &self.mount)
            .field("key", &self.key)
            .finish()
    }
}

impl OpenBaoConfig {
    /// Read the configuration from the process environment.
    ///
    /// A missing address or token is [`StoreError::Invalid`]: the caller asked
    /// for OpenBao, so it must say which one and how to authenticate. Values it
    /// cannot use are refused here rather than at the first credential use.
    pub fn from_env() -> Result<Self, StoreError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// [`OpenBaoConfig::from_env`] with an injected lookup, for tests and for
    /// hosts that keep configuration somewhere other than the environment.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, StoreError> {
        let address = lookup("BAO_ADDR")
            .or_else(|| lookup("VAULT_ADDR"))
            .ok_or(StoreError::Invalid)?;
        let token = match lookup("BAO_TOKEN").or_else(|| lookup("VAULT_TOKEN")) {
            Some(token) => token,
            None => {
                let path = lookup("BAO_TOKEN_FILE")
                    .or_else(|| lookup("VAULT_TOKEN_FILE"))
                    .ok_or(StoreError::Invalid)?;
                read_token_file(&path)?
            }
        };
        let namespace = lookup("BAO_NAMESPACE").or_else(|| lookup("VAULT_NAMESPACE"));
        let mount = lookup("RBQ_OPENBAO_TRANSIT_MOUNT").unwrap_or_else(|| DEFAULT_MOUNT.into());
        let key = lookup("RBQ_OPENBAO_TRANSIT_KEY").unwrap_or_else(|| DEFAULT_KEY.into());
        Self::new(address, token, namespace, mount, key)
    }

    /// Validate and normalise the parts. Addresses keep their scheme; path
    /// segments may not smuggle a second request or escape the mount.
    pub fn new(
        address: String,
        token: String,
        namespace: Option<String>,
        mount: String,
        key: String,
    ) -> Result<Self, StoreError> {
        let address = address.trim().trim_end_matches('/').to_owned();
        if !(address.starts_with("https://") || address.starts_with("http://"))
            || address.len() > 512
            || address.contains(char::is_whitespace)
        {
            return Err(StoreError::Invalid);
        }
        if token.trim().is_empty() || token.len() > MAX_TOKEN as usize {
            return Err(StoreError::Invalid);
        }
        if !path_segment(&mount) || !path_segment(&key) {
            return Err(StoreError::Invalid);
        }
        let namespace = match namespace {
            Some(namespace)
                if namespace.trim().is_empty()
                    || namespace.len() > 256
                    || namespace.contains(char::is_whitespace) =>
            {
                return Err(StoreError::Invalid);
            }
            other => other,
        };
        Ok(Self {
            address,
            token,
            namespace,
            mount,
            key,
        })
    }

    /// What a log line may say about the token: its length, never the value.
    pub fn redacted(&self) -> String {
        format!("{} (token {} bytes)", self.address, self.token.len())
    }
}

/// A `/`-free path segment: letters, digits, `-`, `_` and `.`.
fn path_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn read_token_file(path: &str) -> Result<String, StoreError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|_| StoreError::Unavailable)?;
    let mut token = String::new();
    file.take(MAX_TOKEN)
        .read_to_string(&mut token)
        .map_err(|_| StoreError::Unavailable)?;
    let token = token.trim().to_owned();
    if token.is_empty() {
        return Err(StoreError::Invalid);
    }
    Ok(token)
}

/// The Transit-backed [`Sealer`]. Share one through an `Arc`.
pub struct OpenBaoSealer {
    agent: ureq::Agent,
    config: OpenBaoConfig,
    id: String,
}

impl fmt::Debug for OpenBaoSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenBaoSealer")
            .field("config", &self.config)
            .field("id", &self.id)
            .finish()
    }
}

impl OpenBaoSealer {
    /// Build the sealer. This does not contact OpenBao and does not check that
    /// the key exists; the first seal/open reports that.
    pub fn new(config: OpenBaoConfig) -> Result<Self, StoreError> {
        let agent = ureq::AgentBuilder::new()
            .timeout(TIMEOUT)
            .redirects(0)
            .build();
        let id = format!("{SEALER_ID_PREFIX}:{}/{}", config.mount, config.key);
        Ok(Self { agent, config, id })
    }

    /// [`OpenBaoSealer::new`] with [`OpenBaoConfig::from_env`].
    pub fn from_env() -> Result<Self, StoreError> {
        Self::new(OpenBaoConfig::from_env()?)
    }

    /// Which OpenBao this sealer talks to, without the token.
    pub fn address(&self) -> &str {
        &self.config.address
    }

    fn post(&self, path: &str, body: serde_json::Value) -> Result<serde_json::Value, StoreError> {
        let url = format!("{}/v1/{}/{}", self.config.address, self.config.mount, path);
        let mut request = self
            .agent
            .post(&url)
            .set("X-Vault-Token", &self.config.token)
            .set("Accept", "application/json");
        if let Some(namespace) = &self.config.namespace {
            request = request.set("X-Vault-Namespace", namespace);
        }
        match request.send_json(body) {
            Ok(response) => response
                .into_json::<serde_json::Value>()
                .map_err(|_| StoreError::Invalid),
            Err(error) => Err(map_error(error)),
        }
    }
}

fn map_error(error: ureq::Error) -> StoreError {
    match error {
        // A sealed OpenBao answers 503; it is locked, not broken, and the
        // operator may unseal it. Everything else is unavailable right now.
        ureq::Error::Status(503, _) => StoreError::Locked,
        ureq::Error::Status(401 | 403, _) => StoreError::Denied,
        ureq::Error::Status(404, _) => StoreError::NotFound,
        ureq::Error::Status(400 | 422, _) => StoreError::Invalid,
        ureq::Error::Status(..) | ureq::Error::Transport(_) => StoreError::Unavailable,
    }
}

impl Sealer for OpenBaoSealer {
    fn id(&self) -> &str {
        &self.id
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError> {
        let framed = frame(aad, plaintext);
        let response = self.post(
            &format!("encrypt/{}", self.config.key),
            json!({ "plaintext": B64.encode(&framed) }),
        )?;
        let ciphertext = response
            .get("data")
            .and_then(|data| data.get("ciphertext"))
            .and_then(|value| value.as_str())
            .ok_or(StoreError::Invalid)?;
        if !ciphertext.starts_with("vault:v") || ciphertext.len() > MAX_SEALED {
            return Err(StoreError::Invalid);
        }
        Ok(ciphertext.as_bytes().to_vec())
    }

    fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, StoreError> {
        let ciphertext = std::str::from_utf8(sealed).map_err(|_| StoreError::Invalid)?;
        let response = self.post(
            &format!("decrypt/{}", self.config.key),
            json!({ "ciphertext": ciphertext }),
        )?;
        let encoded = response
            .get("data")
            .and_then(|data| data.get("plaintext"))
            .and_then(|value| value.as_str())
            .ok_or(StoreError::Invalid)?;
        let framed = B64.decode(encoded).map_err(|_| StoreError::Invalid)?;
        unframe(aad, &framed)
    }
}

/// `u32` big-endian associated-data length, the data, then the secret.
fn frame(aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let len = u32::try_from(aad.len()).expect("associated data is a credential id");
    let mut framed = Vec::with_capacity(4 + aad.len() + plaintext.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(aad);
    framed.extend_from_slice(plaintext);
    framed
}

fn unframe(aad: &[u8], framed: &[u8]) -> Result<Vec<u8>, StoreError> {
    if framed.len() < 4 {
        return Err(StoreError::Invalid);
    }
    let bound = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
    let rest = &framed[4..];
    if rest.len() < bound {
        return Err(StoreError::Invalid);
    }
    let (candidate, plaintext) = rest.split_at(bound);
    if !constant_time_eq(candidate, aad) {
        return Err(StoreError::Invalid);
    }
    Ok(plaintext.to_vec())
}

/// Length-checked comparison; the values are short and this is not a hot path.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// A loopback server that answers one request and reports it verbatim.
    fn serve_once(status: u16, body: String) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut head = String::new();
            let mut length = 0_usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).expect("head");
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(value) = line
                    .to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|value| value.trim().parse::<usize>().ok())
                {
                    length = value;
                }
                head.push_str(&line);
            }
            head.push_str("\r\n");
            let mut request = vec![0_u8; length];
            reader.read_exact(&mut request).expect("body");
            let request = String::from_utf8_lossy(&request).into_owned();
            let reason = match status {
                200 => "OK",
                403 => "Forbidden",
                _ => "Error",
            };
            write!(
                stream,
                "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .expect("response");
            stream.flush().expect("flush");
            format!("{head}{request}")
        });
        (format!("http://{address}"), handle)
    }

    fn config(address: String) -> OpenBaoConfig {
        OpenBaoConfig::new(
            address,
            "test-token".into(),
            None,
            "transit".into(),
            "rbq-credentials".into(),
        )
        .expect("config")
    }

    /// The request body's `plaintext` member, base64-decoded by the caller.
    fn sent_plaintext(request: &str) -> String {
        let body = request.split("\r\n\r\n").nth(1).expect("body");
        let value: serde_json::Value = serde_json::from_str(body).expect("json");
        value["plaintext"].as_str().expect("plaintext").to_owned()
    }

    fn decrypt_body(framed: &[u8]) -> String {
        format!(r#"{{"data":{{"plaintext":"{}"}}}}"#, B64.encode(framed))
    }

    #[test]
    fn seal_posts_the_framed_secret_and_keeps_the_ciphertext() {
        let (address, request) =
            serve_once(200, r#"{"data":{"ciphertext":"vault:v1:abc"}}"#.into());
        let sealer = OpenBaoSealer::new(config(address)).expect("sealer");
        let aad = b"rbq.credential-file.v1\0entry";
        let sealed = sealer.seal(b"secret-bytes", aad).expect("seal");
        assert_eq!(sealed, b"vault:v1:abc");
        let request = request.join().expect("request");
        assert!(request.starts_with("POST /v1/transit/encrypt/rbq-credentials HTTP/1.1"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("x-vault-token: test-token")
        );
        let framed = B64.decode(sent_plaintext(&request)).expect("decode");
        assert_eq!(unframe(aad, &framed).expect("unframe"), b"secret-bytes");
    }

    #[test]
    fn open_checks_the_associated_data() {
        let (address, _request) =
            serve_once(200, decrypt_body(&frame(b"entry-a", b"secret-bytes")));
        let sealer = OpenBaoSealer::new(config(address)).expect("sealer");
        assert_eq!(
            sealer.open(b"vault:v1:abc", b"entry-a").expect("open"),
            b"secret-bytes"
        );
    }

    #[test]
    fn open_refuses_a_secret_moved_to_another_entry() {
        let (address, _request) =
            serve_once(200, decrypt_body(&frame(b"entry-a", b"secret-bytes")));
        let sealer = OpenBaoSealer::new(config(address)).expect("sealer");
        assert_eq!(
            sealer
                .open(b"vault:v1:abc", b"entry-b")
                .expect_err("moved secret"),
            StoreError::Invalid
        );
    }

    #[test]
    fn a_denied_request_is_not_unavailable() {
        let (address, _request) = serve_once(403, r#"{"errors":["permission denied"]}"#.into());
        let sealer = OpenBaoSealer::new(config(address)).expect("sealer");
        assert_eq!(
            sealer.seal(b"secret", b"entry").expect_err("denied"),
            StoreError::Denied
        );
    }

    #[test]
    fn configuration_comes_from_the_documented_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = dir.path().join("token");
        std::fs::write(&token, "s.token\n").expect("token file");
        let lookup = move |name: &str| match name {
            "VAULT_ADDR" => Some("https://bao.example:8200/".to_owned()),
            "BAO_TOKEN_FILE" => Some(token.to_string_lossy().into_owned()),
            "RBQ_OPENBAO_TRANSIT_KEY" => Some("fleet".to_owned()),
            _ => None,
        };
        let config = OpenBaoConfig::from_lookup(lookup).expect("config");
        assert_eq!(config.address, "https://bao.example:8200");
        assert_eq!(config.token, "s.token");
        assert_eq!(config.mount, "transit");
        assert_eq!(config.key, "fleet");
        assert!(!format!("{config:?}").contains("s.token"));
    }

    #[test]
    fn missing_or_unsafe_configuration_is_refused() {
        assert_eq!(
            OpenBaoConfig::from_lookup(|_| None).expect_err("no address"),
            StoreError::Invalid
        );
        let unsafe_config = |address: &str, token: &str, mount: &str, key: &str| {
            OpenBaoConfig::new(address.into(), token.into(), None, mount.into(), key.into())
                .is_err()
        };
        assert!(unsafe_config("ftp://bao", "t", "transit", "k"));
        assert!(unsafe_config("https://bao", "", "transit", "k"));
        assert!(unsafe_config("https://bao", "t", "../transit", "k"));
        assert!(unsafe_config("https://bao", "t", "transit", "k/../x"));
    }
}
