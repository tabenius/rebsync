//! RS-3: the owner-only, observe-only Sync Explorer backend surface.
//!
//! Projects what the sync machinery *already produced* — `repository_sync::Report`
//! outcomes and layer snapshots — into a single bounded read model,
//! `ragbaz.sync-explorer.v1`. It starts no sync, resolves no conflict, and holds
//! no credential.
//!
//! Security: a raw sync error string can carry a signed URL, a filesystem path or
//! a token, so it is **never surfaced verbatim**. [`classify_error`] maps every
//! error to a closed set of public codes with a fixed, redacted description; the
//! raw string is read to classify and then discarded. The surface is owner-only
//! and fails closed ([`SyncExplorerView::build`]), mirroring the `700`
//! `owner_only_permissions` gate `repository_sync` already enforces for a private
//! pull; the serve/Dash wiring (DA-2) adds the request-level owner check.
//!
//! The core model and redaction are feature-independent; the adapters that read
//! `repository_sync::Report` are gated on the same `peer-http` feature that type
//! is, so the default build still compiles and tests the surface.

use serde::Serialize;

/// Read-model schema identifier.
pub const SCHEMA: &str = "ragbaz.sync-explorer.v1";
/// Source label, as every `v1_*`-style projection carries.
pub const SOURCE: &str = "rbq-native";

const MAX_NODES: usize = 200;
const MAX_LINKS: usize = 200;
const MAX_SNAPSHOTS: usize = 100;
const MAX_DIVERGENCE: usize = 200;
const MAX_ERRORS_PER_LINK: usize = 20;
const MAX_FIELD: usize = 200;
const MAX_KEY: usize = 400;

/// Truncate untrusted/bounded text so a projected field is never unbounded.
fn clip(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        value.to_string()
    } else {
        value.chars().take(max).collect()
    }
}

/// A sync error reduced to a public code and a safe, redacted description.
///
/// The code is drawn from a closed set; the description is fixed per code. No
/// part of the raw error (which may hold a URL, a path or a token) is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SyncErrorInfo {
    pub code: &'static str,
    pub description: &'static str,
}

/// Classify a raw `rejected`/error string into a bounded public code.
///
/// The raw string is inspected only to choose the code; it is never returned.
pub fn classify_error(raw: &str) -> SyncErrorInfo {
    let s = raw.to_ascii_lowercase();
    let code = if s.contains("401")
        || s.contains("403")
        || s.contains("unauthor")
        || s.contains("forbidden")
        || s.contains("permission denied")
    {
        "auth"
    } else if s.contains("timeout") || s.contains("timed out") {
        "timeout"
    } else if s.contains("dns")
        || s.contains("refused")
        || s.contains("unreachable")
        || s.contains("connection")
    {
        "unreachable"
    } else if s.contains("digest")
        || s.contains("checksum")
        || s.contains("verif")
        || s.contains("corrupt")
        || s.contains("mismatch")
    {
        "integrity"
    } else if s.contains("conflict") || s.contains("diverg") {
        "conflict"
    } else {
        "error"
    };
    SyncErrorInfo {
        code,
        description: describe(code),
    }
}

fn describe(code: &str) -> &'static str {
    match code {
        "auth" => "Authentication or authorization was refused by the peer or destination.",
        "timeout" => "The peer or destination did not respond in time.",
        "unreachable" => "The peer or destination could not be reached.",
        "integrity" => "An object failed digest or snapshot verification.",
        "conflict" => "A key diverged; both tips are preserved and none is chosen.",
        _ => "The sync reported an error.",
    }
}

/// A peer or backup destination, by opaque id and fingerprint only.
#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub fingerprint: Option<String>,
    pub reachable: Option<bool>,
}

/// True when a value is a plain opaque token — no URL scheme, userinfo/credential
/// marker, whitespace or control character — so it is safe to surface (M3).
fn is_opaque(value: &str) -> bool {
    !value.contains("://")
        && !value.contains('@')
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// A key fingerprint: hex digits and colons only (e.g. a public-key hash).
fn is_fingerprint(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
}

impl Node {
    /// A topology node, or `None` when its `id`/`kind` is not an opaque token:
    /// a URL or credential is never surfaced as a node identity (M3). A
    /// `fingerprint` that is not a clean key fingerprint is dropped to `None`
    /// rather than surfaced, so a signed URL or path in that slot cannot leak.
    pub fn new(
        id: &str,
        kind: &str,
        fingerprint: Option<&str>,
        reachable: Option<bool>,
    ) -> Option<Self> {
        if !is_opaque(id) || !is_opaque(kind) {
            return None;
        }
        let fingerprint = match fingerprint {
            Some(f) if is_fingerprint(f) => Some(clip(f, MAX_FIELD)),
            _ => None,
        };
        Some(Node {
            id: clip(id, MAX_FIELD),
            kind: clip(kind, MAX_FIELD),
            fingerprint,
            reachable,
        })
    }
}

/// Per-link status: counts and redacted error codes, never payload or raw error.
#[derive(Debug, Clone, Serialize)]
pub struct Link {
    pub direction: String,
    pub peer_id: String,
    pub peer_name: String,
    pub transferred: usize,
    pub already_present: usize,
    pub complete: bool,
    pub conflicts: usize,
    pub errors: Vec<SyncErrorInfo>,
}

impl Link {
    /// Build a link from already-computed status plus the raw `rejected` strings,
    /// which are redacted here: only bounded codes/descriptions are kept.
    #[allow(clippy::too_many_arguments)]
    pub fn from_status(
        direction: &str,
        peer_id: &str,
        peer_name: &str,
        transferred: usize,
        already_present: usize,
        complete: bool,
        conflicts: usize,
        rejected: &[String],
    ) -> Self {
        let errors = rejected
            .iter()
            .take(MAX_ERRORS_PER_LINK)
            .map(|e| classify_error(e))
            .collect();
        Link {
            direction: clip(direction, MAX_FIELD),
            peer_id: clip(peer_id, MAX_FIELD),
            peer_name: clip(peer_name, MAX_FIELD),
            transferred,
            already_present,
            complete,
            conflicts,
            errors,
        }
    }
}

/// A diverged key: which link, and the object key (content-addressed, not a secret).
#[derive(Debug, Clone, Serialize)]
pub struct Divergence {
    pub peer_id: String,
    pub key: String,
}

/// The diverged keys a link preserved — observed, never auto-resolved.
pub fn divergence_from_keys(peer_id: &str, keys: &[String]) -> Vec<Divergence> {
    keys.iter()
        .map(|key| Divergence {
            peer_id: clip(peer_id, MAX_FIELD),
            key: clip(key, MAX_KEY),
        })
        .collect()
}

/// A snapshot revision with its verification result, by digest.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub layer: String,
    pub id: String,
    pub label: String,
    pub created_at: String,
    pub digest: String,
    pub bytes: u64,
    pub verified: Option<bool>,
}

/// The single owner-only `ragbaz.sync-explorer.v1` read model.
#[derive(Debug, Clone, Serialize)]
pub struct SyncExplorerView {
    pub schema: &'static str,
    pub source: &'static str,
    pub observed_at: String,
    pub stale: bool,
    pub topology: Vec<Node>,
    pub links: Vec<Link>,
    pub snapshots: Vec<Snapshot>,
    pub divergence: Vec<Divergence>,
}

impl SyncExplorerView {
    /// Assemble the bounded read model. Owner-only and **fails closed**: with
    /// `owner_permitted == false` it returns an error and produces nothing, never
    /// a partial or empty view that a non-owner could read.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        owner_permitted: bool,
        observed_at: String,
        stale: bool,
        mut topology: Vec<Node>,
        mut links: Vec<Link>,
        mut snapshots: Vec<Snapshot>,
        mut divergence: Vec<Divergence>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(owner_permitted, "sync explorer is owner-only");
        topology.truncate(MAX_NODES);
        links.truncate(MAX_LINKS);
        snapshots.truncate(MAX_SNAPSHOTS);
        divergence.truncate(MAX_DIVERGENCE);
        Ok(SyncExplorerView {
            schema: SCHEMA,
            source: SOURCE,
            observed_at,
            stale,
            topology,
            links,
            snapshots,
            divergence,
        })
    }
}

/// Adapters over the layer snapshot types (`layer` is always compiled).
impl Snapshot {
    pub fn from_manifest(
        manifest: &crate::layer::SnapshotManifest,
        check: Option<&crate::layer::SnapshotCheck>,
    ) -> Self {
        Snapshot {
            layer: clip(&manifest.layer, MAX_FIELD),
            id: clip(&manifest.id, MAX_FIELD),
            label: clip(&manifest.label, MAX_FIELD),
            created_at: manifest.created_at.to_rfc3339(),
            digest: clip(&manifest.digest, MAX_FIELD),
            bytes: manifest.bytes(),
            verified: check.map(|c| c.ok),
        }
    }
}

/// Adapters over `repository_sync::Report`, gated on the same feature that type is.
#[cfg(feature = "peer-http")]
impl Link {
    /// Build a link from a `repository_sync::Report`, redacting every error.
    pub fn from_report(report: &crate::repository_sync::Report) -> Self {
        Link::from_status(
            &report.direction,
            &report.source_id,
            &report.source_name,
            report.transferred,
            report.already_present,
            report.complete,
            report.conflicts.len(),
            &report.rejected,
        )
    }
}

/// The diverged keys a `repository_sync::Report` preserved.
#[cfg(feature = "peer-http")]
pub fn divergence_from_report(report: &crate::repository_sync::Report) -> Vec<Divergence> {
    divergence_from_keys(&report.source_id, &report.conflicts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(rejected: &[String], conflicts: usize) -> Link {
        Link::from_status(
            "push",
            "peer-1",
            "backup",
            3,
            1,
            rejected.is_empty(),
            conflicts,
            rejected,
        )
    }

    #[test]
    fn classify_maps_auth_timeout_unreachable_integrity_conflict_and_default() {
        assert_eq!(classify_error("HTTP 401 Unauthorized").code, "auth");
        assert_eq!(
            classify_error("permission denied for /srv/key").code,
            "auth"
        );
        assert_eq!(
            classify_error("operation timed out after 30s").code,
            "timeout"
        );
        assert_eq!(classify_error("connection refused").code, "unreachable");
        assert_eq!(classify_error("dns lookup failed").code, "unreachable");
        assert_eq!(classify_error("sha256 digest mismatch").code, "integrity");
        assert_eq!(classify_error("key diverged").code, "conflict");
        assert_eq!(classify_error("something odd happened").code, "error");
    }

    #[test]
    fn a_raw_error_with_a_signed_url_and_a_private_path_never_serializes() {
        // The @codex serialization fixture: a signed URL and a private path must
        // not survive into the surface — only the code and the fixed description.
        let raw = "PUT https://bucket.example.com/o?X-Amz-Signature=deadbeefSECRET \
                   from /home/owner/.rbq/secret/key.age failed: 403 forbidden"
            .to_string();
        let view = SyncExplorerView::build(
            true,
            "2026-12-25T00:00:00+00:00".into(),
            false,
            vec![],
            vec![link(&[raw], 0)],
            vec![],
            vec![],
        )
        .unwrap();
        let json = serde_json::to_string(&view).unwrap();
        assert!(
            !json.contains("X-Amz-Signature"),
            "signed URL leaked: {json}"
        );
        assert!(!json.contains("deadbeefSECRET"), "token leaked: {json}");
        assert!(!json.contains("/home/owner"), "private path leaked: {json}");
        assert!(!json.contains("bucket.example.com"), "host leaked: {json}");
        assert!(json.contains("\"code\":\"auth\""), "code missing: {json}");
    }

    #[test]
    fn build_is_owner_only_and_fails_closed() {
        let err = SyncExplorerView::build(
            false,
            "2026-12-25T00:00:00+00:00".into(),
            false,
            vec![],
            vec![],
            vec![],
            vec![],
        );
        assert!(err.is_err(), "a non-owner must get no view at all");
    }

    #[test]
    fn divergence_preserves_keys_and_never_auto_resolves() {
        let keys = vec![
            "pieces/v1/objects/abc".to_string(),
            "pieces/v1/objects/def".to_string(),
        ];
        let div = divergence_from_keys("peer-1", &keys);
        assert_eq!(div.len(), 2);
        assert_eq!(div[0].key, "pieces/v1/objects/abc");
        // conflicts are reported as a count on the link, both tips preserved.
        assert_eq!(link(&[], 2).conflicts, 2);
    }

    #[test]
    fn lists_are_bounded() {
        let links: Vec<Link> = (0..500).map(|_| link(&[], 0)).collect();
        let view = SyncExplorerView::build(
            true,
            "2026-12-25T00:00:00+00:00".into(),
            false,
            vec![],
            links,
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(view.links.len(), MAX_LINKS);
    }

    #[test]
    fn errors_per_link_are_bounded() {
        let rejected: Vec<String> = (0..100).map(|i| format!("error {i}")).collect();
        assert_eq!(link(&rejected, 0).errors.len(), MAX_ERRORS_PER_LINK);
    }

    #[test]
    fn node_rejects_url_or_credential_identities() {
        // M3: a URL or credential is never surfaced as a node identity.
        assert!(Node::new("https://evil.example/x", "peer", None, None).is_none());
        assert!(Node::new("user@host", "peer", None, None).is_none());
        assert!(Node::new("peer-1", "back up", None, None).is_none()); // whitespace
        let n = Node::new("peer-1", "peer", Some("ab:cd:ef"), Some(true)).unwrap();
        assert_eq!(n.fingerprint.as_deref(), Some("ab:cd:ef"));
        // A signed URL / credential in the fingerprint slot is dropped, not surfaced.
        let n2 = Node::new("peer-1", "peer", Some("https://x/key?sig=SECRET"), None).unwrap();
        assert_eq!(n2.fingerprint, None);
    }
}
