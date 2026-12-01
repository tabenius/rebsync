//! Portable configuration model for named rbq peers.
//!
//! This module owns only data and rules: names, connection syntax, token-file
//! discipline and a redacted view for `rbq config explain`. It performs no I/O
//! and opens no sockets. The native host resolves [`PeerConnection`] into an
//! HTTP or paired QUIC peer when a command actually needs one.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

/// Maximum length of a peer name used in `[peers.NAME]`.
pub const MAX_NAME_BYTES: usize = 64;
const MAX_CONNECTION_BYTES: usize = 2048;
const MAX_TOKEN_FILE_BYTES: usize = 4096;
const MAX_DESCRIPTION_BYTES: usize = 200;

/// A connection after portable validation. Tokens are deliberately absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerConnection {
    /// `https://HOST:PORT` (or legacy `http://HOST:PORT`) with an optional key pin.
    Http { base: String, pin: Option<String> },
    /// A server recorded by `rbq peer pair` under this name.
    Paired { name: String },
}

impl PeerConnection {
    /// HTTP peers authenticate with a token; paired QUIC peers use their key.
    pub fn requires_token_file(&self) -> bool {
        matches!(self, Self::Http { .. })
    }

    /// A token-free description safe for reports and `config explain`.
    pub fn redacted(&self) -> String {
        match self {
            Self::Http {
                base,
                pin: Some(pin),
            } => format!("{base}?peer={pin}"),
            Self::Http { base, pin: None } => base.clone(),
            Self::Paired { name } => format!("paired:{name}"),
        }
    }
}

/// One named peer in `[peers.NAME]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// `rbq+https://HOST:PORT/v1?peer=ID`, legacy `http://HOST:PORT`, or
    /// `paired:NAME`. Inline `token=` is always refused.
    pub connection: String,
    /// Owner-only file holding the peer token. Required for HTTP peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    /// Human label; never an identity or a transport address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl PeerConfig {
    pub fn connection(&self) -> Result<PeerConnection> {
        parse_connection(&self.connection)
    }

    pub fn validate(&self) -> Result<()> {
        let connection = self.connection()?;
        match (&self.token_file, connection.requires_token_file()) {
            (Some(path), _) => validate_token_file(path)?,
            (None, true) => bail!(
                "an HTTP peer needs token_file: keep the token in an owner-only file, never in the connection string"
            ),
            (None, false) => {}
        }
        if let Some(description) = &self.description {
            ensure!(
                !description.is_empty()
                    && description.len() <= MAX_DESCRIPTION_BYTES
                    && description
                        .chars()
                        .all(|c| !c.is_control() && !c.is_whitespace() || c == ' '),
                "description must be 1..{MAX_DESCRIPTION_BYTES} printable characters"
            );
        }
        Ok(())
    }
}

/// All named peers, keyed by the name used in `[peers.NAME]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PeerCatalog {
    pub peers: BTreeMap<String, PeerConfig>,
}

impl PeerCatalog {
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&PeerConfig> {
        self.peers.get(name)
    }

    pub fn validate(&self) -> Result<()> {
        for (name, peer) in &self.peers {
            validate_peer_name(name).with_context(|| format!("peer name {name:?}"))?;
            peer.validate().with_context(|| format!("peer {name:?}"))?;
        }
        Ok(())
    }

    /// Values safe to print: connection strings without tokens, file paths and
    /// descriptions. An invalid connection is marked rather than echoed back.
    pub fn redacted(&self) -> BTreeMap<String, PeerSummary> {
        self.peers
            .iter()
            .map(|(name, peer)| {
                (
                    name.clone(),
                    PeerSummary {
                        connection: peer
                            .connection()
                            .map(|connection| connection.redacted())
                            .unwrap_or_else(|_| "<invalid connection>".into()),
                        token_file: peer.token_file.clone(),
                        description: peer.description.clone(),
                    },
                )
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PeerSummary {
    pub connection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Names are labels for people and `paired:NAME`, not identities.
pub fn validate_peer_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= MAX_NAME_BYTES,
        "a peer name is 1..{MAX_NAME_BYTES} characters"
    );
    ensure!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "a peer name may contain only letters, digits, '-', '_' or '.'"
    );
    ensure!(
        name.as_bytes()[0].is_ascii_alphanumeric()
            && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric(),
        "a peer name must start and end with a letter or digit"
    );
    Ok(())
}

/// Parse connection syntax without resolving a name or opening a transport.
pub fn parse_connection(connection: &str) -> Result<PeerConnection> {
    let raw = connection.trim();
    ensure!(
        !raw.is_empty() && raw.len() <= MAX_CONNECTION_BYTES,
        "peer connection must be 1..{MAX_CONNECTION_BYTES} characters"
    );
    ensure!(
        raw.chars().all(|c| !c.is_control() && !c.is_whitespace()),
        "peer connection cannot contain whitespace or control characters"
    );
    ensure!(
        !raw.to_ascii_lowercase().contains("token="),
        "peer tokens belong in token_file, not in configuration"
    );
    ensure!(
        !raw.contains('@'),
        "peer connection cannot contain userinfo"
    );

    if let Some(name) = raw.strip_prefix("paired:") {
        validate_peer_name(name).context("paired peer name")?;
        return Ok(PeerConnection::Paired { name: name.into() });
    }

    let (scheme, rest) = if let Some(rest) = raw
        .strip_prefix("rbq+https://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        ("https", rest)
    } else if let Some(rest) = raw
        .strip_prefix("rbq+http://")
        .or_else(|| raw.strip_prefix("http://"))
    {
        ("http", rest)
    } else {
        bail!("peer connection must be https://HOST:PORT, http://HOST:PORT or paired:NAME")
    };
    let (location, query) = rest.split_once('?').unwrap_or((rest, ""));
    let location = location.trim_end_matches('/');
    let location = location.strip_suffix("/v1").unwrap_or(location);
    ensure!(
        !location.is_empty() && !location.contains('/'),
        "peer address must be HOST:PORT"
    );
    let (host, port) = location
        .rsplit_once(':')
        .context("peer address must be HOST:PORT")?;
    ensure!(!host.is_empty(), "peer host cannot be empty");
    ensure!(
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        "peer port must be a number"
    );
    let port: u16 = port
        .parse()
        .context("peer port must be between 1 and 65535")?;
    ensure!(port > 0, "peer port must be between 1 and 65535");

    let mut pin = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        if let Some(id) = pair.strip_prefix("peer=") {
            ensure!(pin.is_none(), "duplicate peer pin");
            ensure!(
                id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "a peer id is 64 hexadecimal characters"
            );
            pin = Some(id.to_ascii_lowercase());
        } else {
            bail!("unsupported peer connection option: {pair}");
        }
    }
    if scheme == "https" {
        ensure!(
            pin.is_some(),
            "https peers must pin the peer key: add ?peer=<id shown by the app>"
        );
    } else {
        ensure!(pin.is_none(), "http peers cannot carry a key pin");
    }
    Ok(PeerConnection::Http {
        base: format!("{scheme}://{location}"),
        pin,
    })
}

fn validate_token_file(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && path.len() <= MAX_TOKEN_FILE_BYTES
            && path.chars().all(|c| !c.is_control() && !c.is_whitespace()),
        "token_file must be 1..{MAX_TOKEN_FILE_BYTES} printable characters"
    );
    ensure!(
        !Path::new(path)
            .components()
            .any(|component| matches!(component, Component::ParentDir)),
        "token_file cannot contain '..'"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn peer_names_are_constrained() {
        for name in ["phone", "laptop-1", "edge_01", "box.example"] {
            validate_peer_name(name).expect("valid name");
        }
        for name in [
            "",
            "-phone",
            "phone.",
            "with space",
            "bad!",
            &"x".repeat(65),
        ] {
            validate_peer_name(name).expect_err("invalid name accepted");
        }
    }

    #[test]
    fn http_peers_require_an_owner_only_token_file() -> Result<()> {
        let connection = parse_connection("rbq+http://phone.local:8787/v1/")?;
        assert_eq!(
            connection,
            PeerConnection::Http {
                base: "http://phone.local:8787".into(),
                pin: None
            }
        );
        assert!(connection.requires_token_file());
        let peer = PeerConfig {
            connection: "http://phone.local:8787".into(),
            token_file: None,
            description: None,
        };
        assert!(peer.validate().is_err());
        let peer = PeerConfig {
            token_file: Some("/private/peer-token".into()),
            ..peer
        };
        peer.validate()?;
        let with_token = PeerConfig {
            connection: "http://phone.local:8787?token=SECRET".into(),
            token_file: Some("/private/peer-token".into()),
            description: None,
        };
        assert!(with_token.validate().is_err());
        Ok(())
    }

    #[test]
    fn https_peers_must_pin_the_peer() -> Result<()> {
        let good = format!("rbq+https://phone.local:8787/v1?peer={PIN}");
        let connection = parse_connection(&good)?;
        assert_eq!(
            connection,
            PeerConnection::Http {
                base: "https://phone.local:8787".into(),
                pin: Some(PIN.into())
            }
        );
        assert!(connection.redacted().ends_with(PIN));
        for bad in [
            "https://phone.local:8787".to_owned(),
            "https://user@phone.local:8787?peer=".to_owned() + PIN,
            format!("https://phone.local:8787?peer={}&extra=1", "b".repeat(64)),
            format!("https://phone.local:8787?peer={}", "z".repeat(64)),
        ] {
            parse_connection(&bad).expect_err("invalid peer connection accepted");
        }
        Ok(())
    }

    #[test]
    fn paired_peers_need_no_inline_secret() -> Result<()> {
        let connection = parse_connection("paired:laptop-1")?;
        assert_eq!(
            connection,
            PeerConnection::Paired {
                name: "laptop-1".into()
            }
        );
        assert!(!connection.requires_token_file());
        let peer = PeerConfig {
            connection: "paired:laptop-1".into(),
            token_file: None,
            description: Some("work laptop".into()),
        };
        peer.validate()?;
        Ok(())
    }

    #[test]
    fn catalog_validates_names_and_redacts() -> Result<()> {
        let catalog: PeerCatalog = serde_json::from_value(json!({
            "phone": {
                "connection": format!("rbq+https://phone.local:8787/v1?peer={PIN}"),
                "token_file": "/private/peer-token",
                "description": "phone"
            },
            "laptop": { "connection": "paired:laptop" }
        }))?;
        catalog.validate()?;
        let redacted = serde_json::to_value(catalog.redacted())?;
        let text = redacted.to_string();
        assert!(!text.contains("SECRET"));
        assert!(text.contains("/private/peer-token"));
        assert!(text.contains("paired:laptop"));
        assert_eq!(
            serde_json::from_value::<PeerCatalog>(serde_json::to_value(&catalog)?)?,
            catalog
        );

        let bad: PeerCatalog = serde_json::from_value(json!({
            "Bad Name": { "connection": "paired:laptop" }
        }))?;
        assert!(bad.validate().is_err());
        assert!(
            serde_json::from_value::<PeerConfig>(json!({
                "connection": "paired:laptop", "unknown": true
            }))
            .is_err()
        );
        Ok(())
    }
}
