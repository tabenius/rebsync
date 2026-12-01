//! Native discovery and pulls for `rebsync_core::repo_registry`.
//!
//! Frog is reached three ways: its CLI as a subprocess, its model API over
//! HTTP(S), or the same API over a Unix socket. The API knows identities only;
//! checkouts on this box are found by walking a root and computing Frog keys,
//! as Frog's own local projection does, so no Frog process is needed.
use crate::process;
use anyhow::{Context, Result, bail, ensure};
use rebsync_core::repo_registry::{
    self as model, Checkout, DirOptions, Endpoint, Host, PullResult, Source,
};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Model API responses are capped like Frog's own client.
const MAX_BODY: usize = 1024 * 1024;
const LOOPBACK: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

pub struct NativeHost {
    pub frog_binary: PathBuf,
    pub frog_workspace: Option<String>,
    /// Walked to resolve model API repositories to checkouts on this box.
    pub frog_root: Option<PathBuf>,
    pub dir: DirOptions,
    pub timeout_seconds: u64,
}

impl Host for NativeHost {
    fn discover(&self, source: &Source) -> Result<Vec<Checkout>> {
        ensure!(self.timeout_seconds > 0, "timeout must be positive");
        match source {
            Source::Frog => self.frog_cli(),
            Source::FrogApi(endpoint) => self.frog_api(endpoint),
            Source::Dir(root) => self.walk(root),
        }
    }
}

impl NativeHost {
    fn frog(&self, args: &[&str]) -> Result<Value> {
        let mut command = Command::new(&self.frog_binary);
        command.args(["--json", "--no-color", "--no-pager"]);
        if let Some(workspace) = &self.frog_workspace {
            command.args(["--model-workspace", workspace]);
        }
        command.args(args);
        let output = process::run(&mut command, self.timeout_seconds, None)
            .context("run Frog (model-backed CLI required)")?;
        let value: Value =
            serde_json::from_slice(&output.stdout).context("Frog returned invalid JSON")?;
        ensure!(
            output.success && value["ok"] == true,
            "Frog {}: {}",
            args.join(" "),
            model::error_text(&value)
        );
        Ok(value)
    }

    fn frog_cli(&self) -> Result<Vec<Checkout>> {
        let identities = model::parse_frog_list(&self.frog(&["repo", "list"])?)?;
        Ok(identities
            .into_iter()
            .map(|(key, name)| {
                let mut checkout = Checkout::new(key.clone(), name, None);
                // whereis owns local projection and remote-only resolution.
                let resolved = self.frog(&["whereis", &key]).and_then(|value| {
                    let path = value["local_path"]
                        .as_str()
                        .or_else(|| value["path"].as_str())
                        .context("Frog whereis returned no local path")?;
                    let path = PathBuf::from(path);
                    ensure!(path.is_absolute(), "Frog local path must be absolute");
                    path.canonicalize().context("local checkout is unavailable")
                });
                match resolved {
                    Ok(path) => checkout.path = Some(path),
                    Err(error) => checkout.unavailable = Some(format!("{error:#}")),
                }
                checkout
            })
            .collect())
    }

    fn frog_api(&self, endpoint: &Endpoint) -> Result<Vec<Checkout>> {
        let settings = ModelSettings::load(endpoint, self.frog_workspace.as_deref())?;
        let path = format!(
            "/v1/workspaces/{}/repositories?limit={}",
            encode(&settings.workspace),
            model::MODEL_REPOSITORY_LIMIT
        );
        let token = settings.token.as_deref();
        let timeout = self.timeout_seconds;
        let (status, body) = match &settings.target {
            Target::Url(base) if base.starts_with("https://") => {
                https_get(base, &path, token, timeout)?
            }
            Target::Url(base) => loopback_get(base, &path, token, timeout)?,
            Target::Unix(socket) => unix_get(socket, &path, token, timeout)?,
        };
        let value: Value = serde_json::from_slice(&body)
            .with_context(|| format!("Frog model API answered HTTP {status} without JSON"))?;
        ensure!(
            status == 200,
            "Frog model API returned HTTP {status}: {}",
            model::error_text(&value)
        );
        let identities = model::parse_model_repositories(&value)?;
        let local = match &self.frog_root {
            Some(root) => self.walk(root)?,
            None => Vec::new(),
        };
        Ok(identities
            .into_iter()
            .map(|(key, name)| {
                // Same-named checkouts first, as Frog's projection prefers.
                let path = local
                    .iter()
                    .filter(|seen| seen.repo_key == key)
                    .min_by_key(|seen| seen.name != name)
                    .and_then(|seen| seen.path.clone());
                let mut checkout = Checkout::new(key, name, path);
                if checkout.path.is_none() {
                    checkout.unavailable = Some(match &self.frog_root {
                        Some(root) => format!("no checkout under {}", root.display()),
                        None => "no local checkout resolved; set --frog-root or add a dir: source"
                            .into(),
                    });
                }
                checkout
            })
            .collect())
    }

    /// Recursive Git discovery. A directory holding `.git` (directory or
    /// worktree file) is a checkout; its contents, including nested
    /// repositories, are not walked. Symbolic links are not followed.
    fn walk(&self, root: &Path) -> Result<Vec<Checkout>> {
        let root = root
            .canonicalize()
            .with_context(|| format!("directory {} is unavailable", root.display()))?;
        ensure!(root.is_dir(), "{} is not a directory", root.display());
        let mut checkouts = Vec::new();
        let mut walker = walkdir::WalkDir::new(&root)
            .follow_links(false)
            .max_depth(self.dir.max_depth)
            .into_iter();
        while let Some(entry) = walker.next() {
            // Unreadable subdirectories are skipped; the root was checked above.
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_dir() {
                continue;
            }
            let path = entry.path();
            if entry.depth() > 0
                && self.dir.exclude.iter().any(|pattern| {
                    entry.file_name() == pattern.as_str() || path == root.join(pattern)
                })
            {
                walker.skip_current_dir();
                continue;
            }
            if path.join(".git").symlink_metadata().is_ok() {
                checkouts.push(Checkout::new(
                    self.frog_key(path),
                    entry.file_name().to_string_lossy().into_owned(),
                    Some(path.to_path_buf()),
                ));
                walker.skip_current_dir();
            }
        }
        Ok(checkouts)
    }

    /// Frog's key for a checkout, with Frog's fallbacks on any Git failure.
    fn frog_key(&self, path: &Path) -> String {
        let frogid = std::fs::read_to_string(path.join(".frogid")).ok();
        let mut command = Command::new("git");
        command
            .arg("-C")
            .arg(path)
            .args(["remote", "get-url", "origin"])
            .env("GIT_TERMINAL_PROMPT", "0");
        scrub_git_env(&mut command);
        let origin = process::run(&mut command, self.timeout_seconds, None)
            .ok()
            .filter(|output| output.success)
            .and_then(|output| String::from_utf8(output.stdout).ok());
        model::frog_key(frogid.as_deref(), origin.as_deref(), path)
    }
}

enum Target {
    Url(String),
    Unix(PathBuf),
}

/// Frog's model client settings: explicit values, then FROG_MODEL_* variables,
/// then `~/.frog/model-server/config.json`. Tokens never come from arguments.
struct ModelSettings {
    target: Target,
    workspace: String,
    token: Option<String>,
}

impl ModelSettings {
    fn load(endpoint: &Endpoint, workspace: Option<&str>) -> Result<Self> {
        let sidecar = match std::env::var_os("HOME") {
            Some(home) => {
                let path = Path::new(&home).join(".frog/model-server/config.json");
                match std::fs::read(&path) {
                    Ok(bytes) => serde_json::from_slice(&bytes)
                        .with_context(|| format!("invalid {}", path.display()))?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Value::Null,
                    Err(error) => return Err(error).context("read Frog model-server config"),
                }
            }
            None => Value::Null,
        };
        let setting = |env: &str, keys: &[&str]| {
            std::env::var(env)
                .ok()
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    keys.iter()
                        .find_map(|key| sidecar[*key].as_str().map(str::to_owned))
                })
        };
        let target = match endpoint {
            Endpoint::Configured => Target::Url(checked_url(
                &setting("FROG_MODEL_URL", &["url", "model_server_url"])
                    .unwrap_or_else(|| "http://localhost:9091/".into()),
            )?),
            Endpoint::Url(url) => Target::Url(checked_url(url)?),
            Endpoint::Unix(path) => Target::Unix(path.clone()),
        };
        let workspace = workspace
            .map(str::to_owned)
            .or_else(|| setting("FROG_MODEL_WORKSPACE", &["workspace"]))
            .unwrap_or_else(|| "local".into());
        let token = match std::env::var("FROG_MODEL_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
        {
            Some(token) => Some(token),
            None => match setting("FROG_MODEL_TOKEN_FILE", &["token_file"]) {
                Some(file) => Some(read_token(Path::new(&file))?),
                None => None,
            },
        };
        if let Some(token) = &token {
            ensure!(
                (32..=4096).contains(&token.len()) && !token.chars().any(char::is_control),
                "Frog model token must contain 32-4096 printable characters"
            );
        }
        Ok(Self {
            target,
            workspace,
            token,
        })
    }
}

fn read_token(path: &Path) -> Result<String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(4097).read_to_string(&mut text))
        .with_context(|| format!("read Frog model token {}", path.display()))?;
    Ok(text.trim().to_owned())
}

/// HTTPS anywhere, plain HTTP to loopback only; never credentials, query or
/// fragment. Returns the base URL without a trailing slash.
fn checked_url(url: &str) -> Result<String> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .context("Frog model URL needs a scheme")?;
    ensure!(
        !rest.contains(['@', '?', '#']),
        "Frog model URL must not carry credentials, query or fragment"
    );
    let authority = rest.split('/').next().unwrap_or_default();
    let host = match authority.strip_prefix('[') {
        Some(v6) => format!("[{}", v6.split(']').next().unwrap_or_default()) + "]",
        None => authority
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase(),
    };
    ensure!(
        !host.is_empty() && host != "[]",
        "Frog model URL must name a host"
    );
    match scheme {
        "https" => {}
        "http" if LOOPBACK.contains(&host.as_str()) => {}
        _ => bail!("Frog model URL must be https:// (plain http only on loopback)"),
    }
    Ok(url.trim_end_matches('/').to_owned())
}

/// Percent-encode one path segment.
fn encode(segment: &str) -> String {
    segment
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(feature = "https")]
fn https_get(base: &str, path: &str, token: Option<&str>, timeout: u64) -> Result<(u16, Vec<u8>)> {
    // No redirects and no proxy: the token goes only to the named endpoint.
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(timeout))
        .build();
    let mut request = agent
        .get(&format!("{base}{path}"))
        .set("Accept", "application/json")
        .set("User-Agent", "rbq/1");
    if let Some(token) = token {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    let response = match request.call() {
        Ok(response) | Err(ureq::Error::Status(_, response)) => response,
        Err(error) => bail!("Frog model API unreachable: {}", error.kind()),
    };
    let status = response.status();
    let mut body = Vec::new();
    response
        .into_reader()
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut body)?;
    ensure!(
        body.len() <= MAX_BODY,
        "Frog model API response exceeded 1 MiB"
    );
    Ok((status, body))
}

#[cfg(not(feature = "https"))]
fn https_get(_: &str, _: &str, _: Option<&str>, _: u64) -> Result<(u16, Vec<u8>)> {
    bail!("https Frog sources need rbq-native's https feature; use loopback HTTP or frog:unix:")
}

/// Plain HTTP, which `checked_url` admits only to loopback.
fn loopback_get(
    base: &str,
    path: &str,
    token: Option<&str>,
    timeout: u64,
) -> Result<(u16, Vec<u8>)> {
    use std::net::{TcpStream, ToSocketAddrs};
    let rest = base.strip_prefix("http://").context("not an http:// URL")?;
    let (authority, prefix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let address = if authority.ends_with(']')
        || !authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    {
        format!("{authority}:80")
    } else {
        authority.to_owned()
    };
    // localhost may name ::1 first while a server listens on 127.0.0.1 only.
    let mut last = None;
    let mut connected = None;
    for target in address
        .to_socket_addrs()
        .context("resolve Frog model address")?
        .filter(|address| address.ip().is_loopback())
    {
        match TcpStream::connect_timeout(&target, Duration::from_secs(timeout)) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(error) => last = Some(error),
        }
    }
    let stream = match (connected, last) {
        (Some(stream), _) => stream,
        (None, Some(error)) => return Err(error).context("Frog model API unreachable"),
        (None, None) => bail!("Frog model host does not resolve to loopback"),
    };
    stream.set_read_timeout(Some(Duration::from_secs(timeout)))?;
    stream.set_write_timeout(Some(Duration::from_secs(timeout)))?;
    http10_get(stream, authority, &format!("{prefix}{path}"), token)
}

#[cfg(unix)]
fn unix_get(
    socket: &Path,
    path: &str,
    token: Option<&str>,
    timeout: u64,
) -> Result<(u16, Vec<u8>)> {
    let stream = std::os::unix::net::UnixStream::connect(socket)
        .with_context(|| format!("Frog model socket {} unreachable", socket.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(timeout)))?;
    stream.set_write_timeout(Some(Duration::from_secs(timeout)))?;
    http10_get(stream, "localhost", path, token)
}

#[cfg(not(unix))]
fn unix_get(_: &Path, _: &str, _: Option<&str>, _: u64) -> Result<(u16, Vec<u8>)> {
    bail!("Unix-socket Frog sources need a Unix host")
}

/// One HTTP/1.0 GET; the response body ends at EOF. Bounded like Frog's client.
fn http10_get(
    mut stream: impl Read + std::io::Write,
    host: &str,
    path: &str,
    token: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    let mut request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nAccept: application/json\r\nUser-Agent: rbq/1\r\n"
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    let mut raw = Vec::new();
    stream
        .take(MAX_BODY as u64 + 64 * 1024)
        .read_to_end(&mut raw)
        .context("read Frog model response")?;
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("malformed HTTP response from Frog model API")?;
    let head = std::str::from_utf8(&raw[..split]).context("non-UTF-8 HTTP headers")?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .context("malformed HTTP status line from Frog model API")?;
    ensure!(
        !head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "Frog model API sent a chunked response to an HTTP/1.0 request"
    );
    let body = raw[split + 4..].to_vec();
    ensure!(
        body.len() <= MAX_BODY,
        "Frog model API response exceeded 1 MiB"
    );
    Ok((status, body))
}

fn scrub_git_env(command: &mut Command) {
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        command.env_remove(key);
    }
}

fn git(path: &Path) -> Command {
    let mut command = process::git(path);
    scrub_git_env(&mut command);
    command
}

/// Pull the current branch of each selected checkout with `--ff-only`,
/// continuing through the selection; duplicate paths are pulled once.
pub fn pull(
    checkouts: Vec<Checkout>,
    names: &[String],
    dry_run: bool,
    timeout_seconds: u64,
) -> Result<Vec<PullResult>> {
    ensure!(timeout_seconds > 0, "timeout must be positive");
    let mut paths = BTreeSet::new();
    let mut results = Vec::new();
    for checkout in model::select(checkouts, names)? {
        let mut result = PullResult {
            checkout,
            status: "skipped".into(),
            reason: None,
            before: None,
            after: None,
        };
        if let Some(path) = &result.checkout.path {
            if !paths.insert(path.clone()) {
                result.status = "duplicate".into();
                result.reason = Some("checkout already included".into());
            } else if let Err(error) = pull_one(&mut result, dry_run, timeout_seconds) {
                result.status = "failed".into();
                result.reason = Some(format!("{error:#}"));
            }
        } else {
            result.reason = result.checkout.unavailable.clone();
        }
        results.push(result);
    }
    Ok(results)
}

fn pull_one(result: &mut PullResult, dry_run: bool, timeout: u64) -> Result<()> {
    let path = result
        .checkout
        .path
        .as_ref()
        .context("missing local path")?;
    let top = process::text(git(path).args(["rev-parse", "--show-toplevel"]), timeout)
        .context("not a Git working tree")?;
    ensure!(
        PathBuf::from(top).canonicalize()? == *path,
        "registered path is not a Git working-tree root"
    );
    let branch = process::run(
        git(path).args(["symbolic-ref", "--quiet", "HEAD"]),
        timeout,
        None,
    )?;
    if !branch.success {
        result.reason = Some("detached HEAD".into());
        return Ok(());
    }
    let upstream = process::run(
        git(path).args(["rev-parse", "--verify", "@{upstream}"]),
        timeout,
        None,
    )?;
    if !upstream.success {
        result.reason = Some("current branch has no upstream".into());
        return Ok(());
    }
    let dirty = process::checked(
        git(path).args(["status", "--porcelain", "--untracked-files=normal"]),
        timeout,
    )?;
    if !dirty.is_empty() {
        result.reason = Some("working tree has local changes".into());
        return Ok(());
    }
    for state in [
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "rebase-merge",
        "rebase-apply",
    ] {
        let state_path =
            process::text(git(path).args(["rev-parse", "--git-path", state]), timeout)?;
        if path.join(state_path).exists() {
            result.reason = Some("Git operation is in progress".into());
            return Ok(());
        }
    }
    result.before = Some(process::text(
        git(path).args(["rev-parse", "HEAD"]),
        timeout,
    )?);
    if dry_run {
        result.status = "planned".into();
        return Ok(());
    }
    let output = process::run(
        git(path).args(["pull", "--ff-only", "--no-rebase", "--no-autostash"]),
        timeout,
        None,
    )?;
    result.after = Some(process::text(
        git(path).args(["rev-parse", "HEAD"]),
        timeout,
    )?);
    if !output.success {
        bail!(
            "git pull --ff-only failed (exit {:?}); inspect this checkout for divergence or remote errors",
            output.code
        );
    }
    result.status = if result.before == result.after {
        "up-to-date"
    } else {
        "updated"
    }
    .into();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_urls_are_https_or_loopback_http_without_credentials() {
        assert_eq!(
            checked_url("http://localhost:9091/").unwrap(),
            "http://localhost:9091"
        );
        assert!(checked_url("http://[::1]:9091").is_ok());
        assert!(checked_url("https://frog.example.invalid/api").is_ok());
        for bad in [
            "http://frog.example.invalid",
            "https://user:pw@frog.example.invalid",
            "https://frog.example.invalid/?token=x",
            "ftp://localhost",
            "localhost:9091",
        ] {
            assert!(checked_url(bad).is_err(), "{bad}");
        }
        assert_eq!(encode("a b/ä"), "a%20b%2F%C3%A4");
    }
}
