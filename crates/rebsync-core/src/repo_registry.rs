//! Repository discovery model shared by every host: sources, Frog-compatible
//! identities, registry response parsing, merging and selection. No I/O; a
//! host (rbq-native, or a WASI host) implements [`Host`] for each source.
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

/// Frog model API result envelope.
pub const MODEL_RESULT_SCHEMA: &str = "frog.model-result.v1";
/// The model API's `repositories` query has no paging and caps at 200 rows.
pub const MODEL_REPOSITORY_LIMIT: usize = 200;

/// How a Frog model API is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// Frog's own configuration: FROG_MODEL_URL or its model-server sidecar.
    Configured,
    /// `https://`, or plain `http://` to loopback only.
    Url(String),
    /// HTTP over a local Unix-domain socket.
    Unix(PathBuf),
}

/// Where repositories are discovered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// The `frog` CLI, as a subprocess.
    Frog,
    /// The Frog model API, without a Frog process.
    FrogApi(Endpoint),
    /// A directory walked for Git checkouts.
    Dir(PathBuf),
}

impl Source {
    /// Registry sources own repository names and keys when merged.
    pub fn is_registry(&self) -> bool {
        matches!(self, Self::Frog | Self::FrogApi(_))
    }
}

impl FromStr for Source {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        const KINDS: &str = "frog, frog:api, frog:URL, frog:unix:PATH or dir:PATH";
        if text == "frog" {
            return Ok(Self::Frog);
        }
        let (kind, rest) = text.split_once(':').unwrap_or((text, ""));
        match kind {
            "frog" => Ok(Self::FrogApi(match rest {
                "api" => Endpoint::Configured,
                _ if rest.starts_with("unix:") => {
                    let path = PathBuf::from(&rest[5..]);
                    ensure!(
                        path.is_absolute(),
                        "frog:unix: needs an absolute socket path"
                    );
                    Endpoint::Unix(path)
                }
                _ if rest.starts_with("http://") || rest.starts_with("https://") => {
                    Endpoint::Url(rest.to_owned())
                }
                _ => bail!("unknown Frog source {text:?}; use {KINDS}"),
            })),
            "dir" => {
                ensure!(!rest.is_empty(), "dir source needs a path: dir:PATH");
                Ok(Self::Dir(PathBuf::from(rest)))
            }
            "s3" | "peer" | "node" | "sink" => {
                bail!("{kind} sources are not implemented yet; use {KINDS}")
            }
            _ => bail!("unknown source {text:?}; use {KINDS}"),
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frog => f.write_str("frog"),
            Self::FrogApi(Endpoint::Configured) => f.write_str("frog:api"),
            Self::FrogApi(Endpoint::Url(url)) => write!(f, "frog:{url}"),
            Self::FrogApi(Endpoint::Unix(path)) => write!(f, "frog:unix:{}", path.display()),
            Self::Dir(path) => write!(f, "dir:{}", path.display()),
        }
    }
}

/// Directory-walk limits. Excludes match a directory name, or a path that is
/// absolute or relative to the walked root.
#[derive(Clone, Debug)]
pub struct DirOptions {
    pub max_depth: usize,
    pub exclude: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Checkout {
    pub repo_key: String,
    pub name: String,
    pub path: Option<PathBuf>,
    pub unavailable: Option<String>,
    /// Copy type; only working-tree checkouts exist so far.
    pub copy: &'static str,
    pub sources: Vec<String>,
}

impl Checkout {
    pub fn new(repo_key: String, name: String, path: Option<PathBuf>) -> Self {
        Self {
            repo_key,
            name,
            path,
            unavailable: None,
            copy: "checkout",
            sources: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PullResult {
    #[serde(flatten)]
    pub checkout: Checkout,
    pub status: String,
    pub reason: Option<String>,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SourceReport {
    pub source: String,
    pub found: usize,
    pub error: Option<String>,
}

pub struct Discovery {
    pub checkouts: Vec<Checkout>,
    pub sources: Vec<SourceReport>,
}

impl Discovery {
    pub fn partial(&self) -> bool {
        self.sources.iter().any(|source| source.error.is_some())
    }
}

/// Performs the I/O for one source. Implemented natively by rbq-native.
pub trait Host {
    fn discover(&self, source: &Source) -> Result<Vec<Checkout>>;
}

/// Discover every source, merging checkouts reported by several sources.
/// A failed source is reported and skipped; only total failure is an error.
pub fn discover(sources: &[Source], host: &dyn Host) -> Result<Discovery> {
    ensure!(!sources.is_empty(), "no discovery source selected");
    let mut discovery = Discovery {
        checkouts: Vec::new(),
        sources: Vec::new(),
    };
    let mut errors = Vec::new();
    for source in sources {
        let label = source.to_string();
        if discovery.sources.iter().any(|seen| seen.source == label) {
            continue;
        }
        let mut report = SourceReport {
            source: label.clone(),
            found: 0,
            error: None,
        };
        match host.discover(source) {
            Ok(found) => {
                report.found = found.len();
                for checkout in found {
                    merge(
                        &mut discovery.checkouts,
                        checkout,
                        &label,
                        source.is_registry(),
                    );
                }
            }
            Err(error) => {
                errors.push(format!("{label}: {error:#}"));
                report.error = Some(format!("{error:#}"));
            }
        }
        discovery.sources.push(report);
    }
    if errors.len() == discovery.sources.len() {
        bail!("{}", errors.join("; "));
    }
    discovery
        .checkouts
        .sort_by(|a, b| (&a.name, &a.repo_key).cmp(&(&b.name, &b.repo_key)));
    Ok(discovery)
}

/// One entry per checkout. Another source's report joins an entry at the same
/// path, or one of the same identity that has no path yet. Several checkouts
/// of one identity stay separate (every location is kept), as do two keys of
/// one source sharing a path, so pull can report the duplicate.
fn merge(checkouts: &mut Vec<Checkout>, mut checkout: Checkout, label: &str, registry: bool) {
    let existing = checkouts.iter_mut().find(|seen| {
        !seen.sources.iter().any(|source| source == label)
            && ((checkout.path.is_some() && seen.path == checkout.path)
                || (seen.repo_key == checkout.repo_key
                    && (seen.path.is_none() || checkout.path.is_none())))
    });
    match existing {
        Some(seen) => {
            seen.sources.push(label.to_owned());
            if registry {
                seen.repo_key = checkout.repo_key;
                seen.name = checkout.name;
            }
            if seen.path.is_none() && checkout.path.is_some() {
                seen.path = checkout.path.take();
                seen.unavailable = None;
            }
        }
        None => {
            checkout.sources = vec![label.to_owned()];
            checkouts.push(checkout);
        }
    }
}

/// Frog's box-independent repository key: a committed `.frogid`, else
/// `git:` and the first 16 hex digits of SHA-256 of the `origin` URL, else a
/// box-local `path:` key of the canonical path.
pub fn frog_key(frogid: Option<&str>, origin: Option<&str>, canonical: &Path) -> String {
    fn short(text: &str) -> String {
        let digest = Sha256::digest(text.as_bytes());
        digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
    if let Some(id) = frogid.map(str::trim).filter(|id| !id.is_empty()) {
        return id.to_owned();
    }
    if let Some(url) = origin.map(str::trim).filter(|url| !url.is_empty()) {
        return format!("git:{}", short(url));
    }
    format!("path:{}", short(&canonical.to_string_lossy()))
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && !key.starts_with('-') && !key.chars().any(char::is_control)
}

/// Registry identities from `frog --json repo list`: (repo_key, name).
pub fn parse_frog_list(value: &Value) -> Result<Vec<(String, String)>> {
    ensure!(value["ok"] == true, "Frog repo list: {}", error_text(value));
    let rows = value["repos"]
        .as_array()
        .context("Frog repo list has no repos array")?;
    identities(rows, "repo_key", "name")
}

/// Registry identities from the model API's `repositories` result.
pub fn parse_model_repositories(value: &Value) -> Result<Vec<(String, String)>> {
    ensure!(
        value["schema"] == MODEL_RESULT_SCHEMA,
        "unexpected Frog model result schema"
    );
    let rows = value["items"]
        .as_array()
        .context("Frog model result carried no item list")?;
    // The query cannot page; a full page may hide further repositories.
    ensure!(
        rows.len() < MODEL_REPOSITORY_LIMIT,
        "Frog model API returned {MODEL_REPOSITORY_LIMIT} repositories, its unpaged maximum; the list may be truncated"
    );
    identities(rows, "id", "title")
}

fn identities(rows: &[Value], key: &str, name: &str) -> Result<Vec<(String, String)>> {
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for row in rows {
        let id = row[key]
            .as_str()
            .filter(|id| valid_key(id))
            .context("Frog repository has no valid key")?;
        if seen.insert(id.to_owned()) {
            found.push((id.to_owned(), row[name].as_str().unwrap_or(id).to_owned()));
        }
    }
    Ok(found)
}

/// A Frog or model API error payload as one line.
pub fn error_text(value: &Value) -> String {
    let error = &value["error"];
    error
        .as_str()
        .or_else(|| error["message"].as_str())
        .or_else(|| error["code"].as_str())
        .unwrap_or("request failed")
        .to_owned()
}

/// Selected checkouts in order. The whole selection is validated before the
/// caller touches the first checkout; an empty selection means all.
pub fn select(checkouts: Vec<Checkout>, names: &[String]) -> Result<Vec<Checkout>> {
    for name in names {
        let count = checkouts
            .iter()
            .filter(|repo| repo.name == *name || repo.repo_key == *name)
            .count();
        ensure!(count > 0, "unknown repository {name:?}");
        ensure!(
            count == 1,
            "ambiguous repository {name:?}; select its repo_key"
        );
    }
    Ok(checkouts
        .into_iter()
        .filter(|repo| {
            names.is_empty() || names.iter().any(|n| *n == repo.name || *n == repo.repo_key)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_round_trip_and_reject_reserved_kinds() {
        for text in [
            "frog",
            "frog:api",
            "frog:http://localhost:9091",
            "frog:unix:/run/frog.sock",
            "dir:/srv/src",
        ] {
            assert_eq!(text.parse::<Source>().unwrap().to_string(), text);
        }
        for text in [
            "s3://b/p",
            "peer:laptop",
            "frog:ftp://x",
            "frog:unix:rel",
            "dir:",
        ] {
            assert!(text.parse::<Source>().is_err(), "{text}");
        }
    }

    #[test]
    fn frog_key_matches_frog_rules() {
        let path = Path::new("/srv/x");
        assert_eq!(frog_key(Some(" id-1\n"), Some("u"), path), "id-1");
        // sha256("https://example.invalid/r.git")[:16], as Frog computes it.
        assert_eq!(
            frog_key(None, Some("https://example.invalid/r.git\n"), path),
            format!(
                "git:{}",
                &format!("{:x}", Sha256::digest(b"https://example.invalid/r.git"))[..16]
            )
        );
        assert!(frog_key(None, None, path).starts_with("path:"));
    }

    #[test]
    fn model_results_need_schema_and_an_unsaturated_page() {
        let rows = |n: usize| -> Vec<Value> {
            (0..n)
                .map(|i| serde_json::json!({"id": format!("git:{i}"), "title": "t"}))
                .collect()
        };
        let ok = serde_json::json!({"schema": MODEL_RESULT_SCHEMA, "items": rows(2)});
        assert_eq!(parse_model_repositories(&ok).unwrap().len(), 2);
        let full = serde_json::json!({"schema": MODEL_RESULT_SCHEMA, "items": rows(200)});
        assert!(parse_model_repositories(&full).is_err());
        assert!(parse_model_repositories(&serde_json::json!({"items": []})).is_err());
    }
}
