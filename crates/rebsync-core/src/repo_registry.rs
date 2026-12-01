//! Local Git checkouts discovered through Frog's model-backed CLI or a
//! directory walk. Registry identity and box-local paths are deliberately
//! resolved separately; every checkout remembers which sources reported it.
use crate::process;
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    process::Command,
    str::FromStr,
};

pub struct FrogClient {
    pub binary: PathBuf,
    pub workspace: Option<String>,
    pub timeout_seconds: u64,
}

/// Where repositories are discovered. Parsed from `frog` or `dir:PATH`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Frog,
    Dir(PathBuf),
}

impl FromStr for Source {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        if text == "frog" {
            return Ok(Self::Frog);
        }
        let (kind, rest) = text.split_once(':').unwrap_or((text, ""));
        match kind {
            "dir" => {
                ensure!(!rest.is_empty(), "dir source needs a path: dir:PATH");
                Ok(Self::Dir(PathBuf::from(rest)))
            }
            "s3" | "peer" | "node" | "sink" => {
                bail!("{kind} sources are not implemented yet; use frog or dir:PATH")
            }
            _ => bail!("unknown source {text:?}; use frog or dir:PATH"),
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frog => f.write_str("frog"),
            Self::Dir(path) => write!(f, "dir:{}", path.display()),
        }
    }
}

/// Directory-walk limits. Excludes match a directory name, or a path that is
/// absolute or relative to the walked root.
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

/// Discover every source, merging checkouts reported by several sources.
/// A failed source is reported and skipped; only total failure is an error.
pub fn discover(sources: &[Source], frog: &FrogClient, dir: &DirOptions) -> Result<Discovery> {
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
        let found = match source {
            Source::Frog => frog.discover(),
            Source::Dir(root) => discover_dir(root, dir),
        };
        let mut report = SourceReport {
            source: label.clone(),
            found: 0,
            error: None,
        };
        match found {
            Ok(found) => {
                report.found = found.len();
                for checkout in found {
                    merge(&mut discovery.checkouts, checkout, &label);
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

/// Same identity, or the same checkout seen by another source, is one entry.
/// Two keys of one source sharing a path stay separate so pull reports them.
fn merge(checkouts: &mut Vec<Checkout>, mut checkout: Checkout, label: &str) {
    let existing = checkouts.iter_mut().find(|seen| {
        seen.repo_key == checkout.repo_key
            || (checkout.path.is_some()
                && seen.path == checkout.path
                && !seen.sources.iter().any(|source| source == label))
    });
    match existing {
        Some(seen) => {
            if !seen.sources.iter().any(|source| source == label) {
                seen.sources.push(label.to_owned());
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

/// Recursive Git discovery. A directory holding `.git` (directory or worktree
/// file) is a checkout; its contents, including nested repositories, are not
/// walked. Symbolic links are not followed.
pub fn discover_dir(root: &Path, options: &DirOptions) -> Result<Vec<Checkout>> {
    let root = root
        .canonicalize()
        .with_context(|| format!("directory {} is unavailable", root.display()))?;
    ensure!(root.is_dir(), "{} is not a directory", root.display());
    let mut checkouts = Vec::new();
    let mut walker = walkdir::WalkDir::new(&root)
        .follow_links(false)
        .max_depth(options.max_depth)
        .into_iter();
    while let Some(entry) = walker.next() {
        // Unreadable subdirectories are skipped; the root was checked above.
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_dir() {
            continue;
        }
        let path = entry.path();
        if entry.depth() > 0
            && options
                .exclude
                .iter()
                .any(|pattern| entry.file_name() == pattern.as_str() || path == root.join(pattern))
        {
            walker.skip_current_dir();
            continue;
        }
        if path.join(".git").symlink_metadata().is_ok() {
            checkouts.push(Checkout {
                repo_key: format!("dir:{}", path.display()),
                name: entry.file_name().to_string_lossy().into_owned(),
                path: Some(path.to_path_buf()),
                unavailable: None,
                copy: "checkout",
                sources: Vec::new(),
            });
            walker.skip_current_dir();
        }
    }
    Ok(checkouts)
}

impl FrogClient {
    fn request(&self, args: &[&str]) -> Result<Value> {
        ensure!(self.timeout_seconds > 0, "timeout must be positive");
        let mut command = Command::new(&self.binary);
        command.args(["--json", "--no-color", "--no-pager"]);
        if let Some(workspace) = &self.workspace {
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
            value["error"].as_str().unwrap_or("request failed")
        );
        Ok(value)
    }

    pub fn discover(&self) -> Result<Vec<Checkout>> {
        let response = self.request(&["repo", "list"])?;
        let rows = response["repos"]
            .as_array()
            .context("Frog repo list has no repos array")?;
        let mut checkouts = Vec::new();
        let mut keys = BTreeSet::new();
        for row in rows {
            let key = row["repo_key"]
                .as_str()
                .filter(|key| !key.is_empty() && !key.starts_with('-'))
                .context("Frog repository has no valid repo_key")?;
            if !keys.insert(key.to_owned()) {
                continue;
            }
            let mut checkout = Checkout {
                repo_key: key.to_owned(),
                name: row["name"].as_str().unwrap_or(key).to_owned(),
                path: None,
                unavailable: None,
                copy: "checkout",
                sources: Vec::new(),
            };
            // repo_path may contain a model identity rather than a filesystem
            // path. whereis owns local projection and remote-only resolution.
            let resolved = self.request(&["whereis", key]).and_then(|value| {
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
            checkouts.push(checkout);
        }
        Ok(checkouts)
    }
}

fn git(path: &std::path::Path) -> Command {
    let mut command = process::git(path);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
    ] {
        command.env_remove(key);
    }
    command
}

pub fn pull(
    checkouts: Vec<Checkout>,
    names: &[String],
    dry_run: bool,
    timeout_seconds: u64,
) -> Result<Vec<PullResult>> {
    ensure!(timeout_seconds > 0, "timeout must be positive");
    // Validate the entire selection before modifying the first checkout.
    for name in names {
        let count = checkouts
            .iter()
            .filter(|repo| repo.name == *name || repo.repo_key == *name)
            .count();
        ensure!(count > 0, "unknown Frog repository {name:?}");
        ensure!(
            count == 1,
            "ambiguous repository {name:?}; select its repo_key"
        );
    }
    let mut paths = BTreeSet::new();
    let mut results = Vec::new();
    for checkout in checkouts.into_iter().filter(|repo| {
        names.is_empty() || names.iter().any(|n| *n == repo.name || *n == repo.repo_key)
    }) {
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
