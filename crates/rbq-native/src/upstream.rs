//! Upstream summary for discovered checkouts: branches and recent commits on
//! GitHub and on the fleet Forge (Forgejo mirrors), compared with each other
//! and with the local checkout.
//!
//! Bandwidth is the constraint on a thin uplink, so GitHub is only asked for
//! its ref advertisement (`git ls-remote`); commit details come from objects
//! already on this box. `fetch_forge` first copies the Forge mirror's branches
//! into `refs/rbq/forge/*` of each checkout (loopback traffic only), which
//! makes ancestry and commit details available without touching GitHub.
//! GitHub remains authoritative; Forge holds mirrors of it.
use crate::process;
use anyhow::{Context, Result, bail, ensure};
use rebsync_core::repo_registry::Checkout;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
};

const LOOPBACK: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];
const FORGE_NAMESPACE: &str = "refs/rbq/forge/";

#[derive(Clone, Debug)]
pub struct Upstreams {
    /// GitHub base, normally `https://github.com`; `None` skips GitHub.
    pub github: Option<String>,
    /// Credential helper for GitHub (e.g. `!gh auth git-credential`); empty for none.
    pub github_helper: String,
    /// Forge base, e.g. `http://127.0.0.1:3300`; `None` skips the Forge.
    pub forge: Option<String>,
    /// Forge credential helper (a read-only token is enough).
    pub forge_helper: Option<PathBuf>,
    /// GitHub owner -> Forge owner; owners not listed keep their name.
    pub owners: BTreeMap<String, String>,
    pub fetch_forge: bool,
    pub commits: usize,
    pub timeout_seconds: u64,
    pub jobs: usize,
}

#[derive(Debug, Serialize, Clone)]
pub struct Commit {
    pub sha: String,
    pub date: String,
    pub author: String,
    pub subject: String,
}

#[derive(Debug, Serialize)]
pub struct Branch {
    pub name: String,
    pub github: Option<String>,
    pub forge: Option<String>,
    pub local: Option<String>,
    /// in-sync, forge-behind, forge-ahead, diverged, differs (ancestry
    /// unknown locally), github-only, forge-only, local-only.
    pub state: &'static str,
    /// Commits on the local branch that GitHub's branch lacks, when known.
    pub local_ahead: Option<usize>,
    /// Commits on GitHub's branch that the local branch lacks, when known.
    pub local_behind: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct Side {
    pub url: String,
    pub default_branch: Option<String>,
    pub branches: usize,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    #[serde(flatten)]
    pub checkout: Checkout,
    pub status: String,
    pub reason: Option<String>,
    pub github: Option<Side>,
    pub forge: Option<Side>,
    pub forge_fetched: bool,
    pub default_branch: Option<String>,
    pub counts: BTreeMap<&'static str, usize>,
    pub branches: Vec<Branch>,
    /// Newest commits of the default branch (GitHub's tip, else the Forge's).
    pub recent: Vec<Commit>,
}

struct Refs {
    head: Option<String>,
    heads: BTreeMap<String, String>,
}

fn git(path: &Path) -> Command {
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

/// `github.com/OWNER/NAME` from an origin URL (https, ssh or scp-like).
pub fn github_path(url: &str) -> Option<(String, String)> {
    let rest = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))
        .or_else(|| url.strip_prefix("git@github.com:"))?;
    let rest = rest.trim_end_matches('/');
    let rest = rest.strip_suffix(".git").unwrap_or(rest);
    let (owner, name) = rest.split_once('/')?;
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    (valid(owner) && valid(name)).then(|| (owner.to_string(), name.to_string()))
}

/// Forge URLs must be https, or http on loopback (the fleet Forge binds loopback).
pub fn check_forge_url(url: &str) -> Result<()> {
    if url.starts_with("https://") {
        return Ok(());
    }
    let Some(rest) = url.strip_prefix("http://") else {
        bail!("forge URL must be https:// or loopback http://");
    };
    let host = rest.split('/').next().unwrap_or_default();
    let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    ensure!(
        LOOPBACK.contains(&host),
        "plain http is only allowed for a loopback forge"
    );
    Ok(())
}

fn ls_remote(cmd: &mut Command, url: &str, timeout: u64) -> Result<Refs> {
    cmd.args(["ls-remote", "--symref", url, "HEAD", "refs/heads/*"]);
    let out = process::text(cmd, timeout)?;
    let mut refs = Refs {
        head: None,
        heads: BTreeMap::new(),
    };
    for line in out.lines() {
        if let Some(target) = line.strip_prefix("ref: ") {
            if let Some((target, "HEAD")) = target.split_once('\t') {
                refs.head = target.strip_prefix("refs/heads/").map(str::to_string);
            }
        } else if let Some((sha, name)) = line.split_once('\t') {
            if let Some(branch) = name.strip_prefix("refs/heads/") {
                refs.heads.insert(branch.to_string(), sha.to_string());
            }
        }
    }
    Ok(refs)
}

impl Upstreams {
    fn github_cmd(&self, path: &Path) -> Command {
        let mut cmd = git(path);
        // An insteadOf in the user's global config could silently answer a
        // GitHub query from the Forge; read GitHub with an empty global config.
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
        if !self.github_helper.is_empty() {
            let base = self.github.as_deref().unwrap_or("https://github.com");
            cmd.args([
                "-c",
                &format!("credential.{base}.helper={}", self.github_helper),
            ]);
        }
        cmd
    }

    fn forge_cmd(&self, path: &Path) -> Command {
        let mut cmd = git(path);
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
        if let Some(forge) = &self.forge {
            if forge.starts_with("http://") {
                cmd.args(["-c", "protocol.http.allow=always"]);
            }
            if let Some(helper) = &self.forge_helper {
                cmd.args([
                    "-c",
                    &format!("credential.{forge}.helper={}", helper.display()),
                ]);
            }
        }
        cmd
    }

    fn forge_url(&self, owner: &str, name: &str) -> Option<String> {
        let base = self.forge.as_deref()?.trim_end_matches('/');
        let owner = self.owners.get(owner).map(String::as_str).unwrap_or(owner);
        Some(format!("{base}/{owner}/{name}.git"))
    }
}

fn known(path: &Path, sha: &str, timeout: u64) -> bool {
    process::run(
        git(path).args(["cat-file", "-e", &format!("{sha}^{{commit}}")]),
        timeout,
        None,
    )
    .map(|o| o.success)
    .unwrap_or(false)
}

fn is_ancestor(path: &Path, a: &str, b: &str, timeout: u64) -> bool {
    process::run(
        git(path).args(["merge-base", "--is-ancestor", a, b]),
        timeout,
        None,
    )
    .map(|o| o.success)
    .unwrap_or(false)
}

fn count(path: &Path, range: &str, timeout: u64) -> Option<usize> {
    process::text(git(path).args(["rev-list", "--count", range]), timeout)
        .ok()?
        .parse()
        .ok()
}

fn compare(path: &Path, github: &str, forge: &str, timeout: u64) -> &'static str {
    if github == forge {
        return "in-sync";
    }
    if !(known(path, github, timeout) && known(path, forge, timeout)) {
        return "differs";
    }
    if is_ancestor(path, forge, github, timeout) {
        "forge-behind"
    } else if is_ancestor(path, github, forge, timeout) {
        "forge-ahead"
    } else {
        "diverged"
    }
}

fn recent(path: &Path, sha: &str, n: usize, timeout: u64) -> Vec<Commit> {
    if n == 0 || !known(path, sha, timeout) {
        return Vec::new();
    }
    let format = "--format=%H%x1f%cI%x1f%an%x1f%s";
    let Ok(out) = process::text(
        git(path).args(["log", "--no-show-signature", &format!("-n{n}"), format, sha]),
        timeout,
    ) else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|line| {
            let mut f = line.splitn(4, '\x1f');
            Some(Commit {
                sha: f.next()?.into(),
                date: f.next()?.into(),
                author: f.next()?.into(),
                subject: f.next()?.into(),
            })
        })
        .collect()
}

fn summarize(checkout: Checkout, up: &Upstreams) -> Report {
    let mut report = Report {
        checkout,
        status: "ok".into(),
        reason: None,
        github: None,
        forge: None,
        forge_fetched: false,
        default_branch: None,
        counts: BTreeMap::new(),
        branches: Vec::new(),
        recent: Vec::new(),
    };
    if let Err(error) = summarize_into(&mut report, up) {
        report.status = "failed".into();
        report.reason = Some(format!("{error:#}"));
    }
    report
}

fn summarize_into(report: &mut Report, up: &Upstreams) -> Result<()> {
    let timeout = up.timeout_seconds;
    let Some(path) = report.checkout.path.clone() else {
        report.status = "skipped".into();
        report.reason = report.checkout.unavailable.clone();
        return Ok(());
    };
    let origin = process::text(git(&path).args(["remote", "get-url", "origin"]), timeout)
        .context("checkout has no origin remote")?;
    let Some((owner, name)) = github_path(&origin) else {
        report.status = "skipped".into();
        report.reason = Some("origin is not a GitHub repository".into());
        return Ok(());
    };

    let mut github = None;
    if let Some(base) = &up.github {
        let url = format!("{}/{owner}/{name}.git", base.trim_end_matches('/'));
        // One bounded retry: the uplink is flaky and ls-remote is idempotent.
        let result = ls_remote(&mut up.github_cmd(&path), &url, timeout)
            .or_else(|_| ls_remote(&mut up.github_cmd(&path), &url, timeout));
        report.github = Some(side(url, &result));
        github = result.ok();
    }
    let mut forge = None;
    if let Some(url) = up.forge_url(&owner, &name) {
        let result = ls_remote(&mut up.forge_cmd(&path), &url, timeout);
        report.forge = Some(side(url.clone(), &result));
        forge = result.ok();
        if up.fetch_forge && forge.is_some() {
            let refspec = format!("+refs/heads/*:{FORGE_NAMESPACE}*");
            let fetched = process::run(
                up.forge_cmd(&path).args([
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--prune",
                    &url,
                    &refspec,
                ]),
                timeout,
                None,
            )?;
            report.forge_fetched = fetched.success;
        }
    }
    if github.is_none() && forge.is_none() {
        report.status = "unavailable".into();
        report.reason = Some("neither GitHub nor the Forge answered".into());
    }

    let local: BTreeMap<String, String> = process::text(
        git(&path).args([
            "for-each-ref",
            "--format=%(refname:short)\t%(objectname)",
            "refs/heads",
        ]),
        timeout,
    )?
    .lines()
    .filter_map(|l| l.split_once('\t'))
    .map(|(n, s)| (n.to_string(), s.to_string()))
    .collect();

    let empty = BTreeMap::new();
    let gh = github.as_ref().map(|r| &r.heads).unwrap_or(&empty);
    let fj = forge.as_ref().map(|r| &r.heads).unwrap_or(&empty);
    let names: BTreeSet<&String> = gh.keys().chain(fj.keys()).chain(local.keys()).collect();
    for name in names {
        let (g, f, l) = (gh.get(name), fj.get(name), local.get(name));
        let state = match (g, f) {
            (Some(g), Some(f)) => compare(&path, g, f, timeout),
            (Some(_), None) if forge.is_some() => "github-only",
            (None, Some(_)) if github.is_some() => "forge-only",
            (None, None) => "local-only",
            _ => "unknown",
        };
        let (ahead, behind) = match (l, g) {
            (Some(l), Some(g)) if known(&path, g, timeout) => (
                count(&path, &format!("{g}..{l}"), timeout),
                count(&path, &format!("{l}..{g}"), timeout),
            ),
            _ => (None, None),
        };
        *report.counts.entry(state).or_default() += 1;
        report.branches.push(Branch {
            name: name.clone(),
            github: g.cloned(),
            forge: f.cloned(),
            local: l.cloned(),
            state,
            local_ahead: ahead,
            local_behind: behind,
        });
    }

    let default = github
        .as_ref()
        .and_then(|r| r.head.clone())
        .or_else(|| forge.as_ref().and_then(|r| r.head.clone()));
    if let Some(branch) = &default {
        let tip = gh.get(branch).or_else(|| fj.get(branch));
        if let Some(tip) = tip {
            report.recent = recent(&path, tip, up.commits, timeout);
        }
    }
    report.default_branch = default;
    Ok(())
}

fn side(url: String, result: &Result<Refs>) -> Side {
    match result {
        Ok(refs) => Side {
            url,
            default_branch: refs.head.clone(),
            branches: refs.heads.len(),
            error: None,
        },
        Err(error) => Side {
            url,
            default_branch: None,
            branches: 0,
            error: Some(format!("{error:#}")),
        },
    }
}

/// Summarize each checkout's upstreams; checkouts sharing a path are reported once.
pub fn summarize_all(checkouts: Vec<Checkout>, up: &Upstreams) -> Result<Vec<Report>> {
    ensure!(up.timeout_seconds > 0, "timeout must be positive");
    if let Some(forge) = &up.forge {
        check_forge_url(forge)?;
    }
    let mut seen = BTreeSet::new();
    let checkouts: Vec<Checkout> = checkouts
        .into_iter()
        .filter(|c| c.path.as_ref().map_or(true, |p| seen.insert(p.clone())))
        .collect();
    let jobs = up.jobs.max(1);
    let mut slots: Vec<Option<Report>> = (0..checkouts.len()).map(|_| None).collect();
    let queue = std::sync::Mutex::new(checkouts.into_iter().enumerate());
    let done = std::sync::Mutex::new(&mut slots);
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    let next = queue.lock().unwrap().next();
                    let Some((i, checkout)) = next else { break };
                    let report = summarize(checkout, up);
                    done.lock().unwrap()[i] = Some(report);
                }
            });
        }
    });
    Ok(slots.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_origins() {
        let want = Some(("tabenius".to_string(), "rebsync".to_string()));
        assert_eq!(github_path("https://github.com/tabenius/rebsync"), want);
        assert_eq!(github_path("https://github.com/tabenius/rebsync.git"), want);
        assert_eq!(github_path("git@github.com:tabenius/rebsync.git"), want);
        assert_eq!(github_path("ssh://git@github.com/tabenius/rebsync"), want);
        assert_eq!(github_path("https://gitlab.com/tabenius/rebsync"), None);
        assert_eq!(github_path("https://github.com/tabenius/../x"), None);
        assert_eq!(github_path("https://github.com/tabenius"), None);
    }

    #[test]
    fn forge_url_must_be_tls_or_loopback() {
        assert!(check_forge_url("http://127.0.0.1:3300").is_ok());
        assert!(check_forge_url("http://localhost:3300/").is_ok());
        assert!(check_forge_url("https://forge.example").is_ok());
        assert!(check_forge_url("http://forge.example").is_err());
        assert!(check_forge_url("file:///srv/forge").is_err());
    }
}
