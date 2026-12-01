//! Read-only status across object layers, private mirrors and Git remotes.
//!
//! Observers take the same per-layer lock that publishers hold exclusively,
//! so `rbq status` never reports a half-written snapshot. No journal or state
//! directory is created by a status read; if no lock file exists, the layer
//! has never been written by this home.

use crate::{Config, inventory, layer, process, storage::ObjectStorage};
use anyhow::Result;
use chrono::Utc;
use serde_json::{Value, json};
use std::{fs, io::BufRead, path::PathBuf};

pub fn enabled(config: &Config, name: &str) -> bool {
    match name {
        "binaries" => config.binaries.enabled,
        "mneme" => config.mneme.enabled,
        "frog" => config.frog.enabled,
        "agenda" => config.agenda.enabled,
        "git" => config.git_layer.enabled,
        _ => false,
    }
}

fn mirror_configured(config: &Config, name: &str) -> bool {
    match name {
        "binaries" => {
            config.binaries.restic
                && (config.binaries.repository.is_some() || config.backup.repository.is_some())
        }
        "mneme" => config.mneme.restic && config.backup.repository.is_some(),
        "frog" => config.frog.restic && config.backup.repository.is_some(),
        "agenda" => config.agenda.restic && config.backup.repository.is_some(),
        // The Git layer is for offline exchange; restic preservation belongs
        // to the enclosing repository backup, not to a bundle snapshot.
        _ => false,
    }
}

/// Most recent journal evidence that this layer was mirrored. Malformed or
/// partial lines are skipped; an append in progress cannot forge a result.
fn mirror_evidence(config: &Config, name: &str) -> Option<Value> {
    let entries = fs::read_dir(&config.rbq_home).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("rbq_") && name.ends_with(".jsonl"))
        })
        .collect();
    paths.sort_by_key(|path| fs::metadata(path).and_then(|meta| meta.modified()).ok());
    paths.reverse();

    let tag = format!("rbq-{name}:");
    for path in paths.into_iter().take(32) {
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(_) => continue,
        };
        let lines: Vec<String> = std::io::BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .collect();
        for line in lines.into_iter().rev() {
            let Ok(event): Result<Value, _> = serde_json::from_str(&line) else {
                continue;
            };
            let kind = event["kind"].as_str().unwrap_or("");
            let matched = if name == "binaries" && kind == "binaries-mirrored" {
                true
            } else if kind == "restic-backup" {
                event["detail"].as_array().is_some_and(|parts| {
                    parts
                        .iter()
                        .any(|part| part.as_str().is_some_and(|value| value.starts_with(&tag)))
                })
            } else {
                false
            };
            if matched {
                return Some(json!({
                    "at": event["at"],
                    "run_id": event["run_id"],
                    "journal": path,
                }));
            }
        }
    }
    None
}

fn progress(logical_bytes: u64, missing_bytes: u64) -> f64 {
    if logical_bytes == 0 {
        return 100.0;
    }
    let done = logical_bytes.saturating_sub(missing_bytes.min(logical_bytes));
    (done as f64 / logical_bytes as f64) * 100.0
}

fn layer_status(
    enabled: bool,
    stats: Option<&layer::LayerStats>,
    mirror: &str,
) -> (&'static str, Option<String>) {
    if !enabled {
        return (
            "disabled",
            Some("layer is disabled in configuration".into()),
        );
    }
    let Some(stats) = stats else {
        return ("unavailable", Some("object store could not be read".into()));
    };
    if stats.missing_chunks > 0 {
        return (
            "incomplete",
            Some(format!(
                "{} chunk(s) missing; re-fetch from private R2",
                stats.missing_chunks
            )),
        );
    }
    if stats.snapshots == 0 {
        return ("empty", Some("no snapshot published yet".into()));
    }
    match mirror {
        "verified" => ("synced", None),
        "unverified" => (
            "mirror-pending",
            Some("mirror is configured but no verified snapshot is recorded".into()),
        ),
        _ => ("local-only", Some("no private mirror configured".into())),
    }
}

fn git_repo_state(
    repo: &inventory::Repository,
    config: &Config,
) -> (Option<u64>, Option<u64>, &'static str, Option<String>) {
    if repo.dirty {
        return (
            None,
            None,
            "attention",
            Some("uncommitted work exists; it is preserved, not exchanged".into()),
        );
    }
    let Some(branch) = repo.branch.as_deref() else {
        return (
            None,
            None,
            "attention",
            Some("detached or unborn HEAD".into()),
        );
    };
    let upstream = repo
        .branches
        .iter()
        .find(|candidate| candidate.name == branch)
        .and_then(|branch| branch.upstream.clone());
    let Some(upstream) = upstream else {
        return (
            None,
            None,
            "unshared",
            Some(format!("branch {branch} has no upstream")),
        );
    };
    // `@{upstream}` is git's own syntax for HEAD's configured upstream; the
    // name is only used for the message.
    let output = process::text(
        process::git(&repo.path).args([
            "rev-list",
            "--left-right",
            "--count",
            "HEAD...@{upstream}",
        ]),
        config.command_timeout_seconds,
    );
    let Ok(output) = output else {
        return (
            None,
            None,
            "unknown",
            Some("local upstream state unavailable".into()),
        );
    };
    let mut counts = output.split_whitespace();
    let ahead = counts.next().and_then(|value| value.parse::<u64>().ok());
    let behind = counts.next().and_then(|value| value.parse::<u64>().ok());
    match (ahead, behind) {
        (Some(0), Some(0)) => (ahead, behind, "synced", None),
        (Some(_), Some(_)) => (
            ahead,
            behind,
            "out-of-sync",
            Some(format!("ahead {ahead:?}, behind {behind:?} of {upstream}")),
        ),
        _ => (
            ahead,
            behind,
            "unknown",
            Some("could not parse git counts".into()),
        ),
    }
}

/// Collect a deterministic, JSON-safe status snapshot. The caller decides how
/// much of it to render; no secrets or repository URLs are included.
pub fn collect(config: &Config, storage: &dyn ObjectStorage, detail: u8) -> Result<Value> {
    collect_with(config, storage, detail, true)
}

/// Layer status only, without walking local Git repositories. `rbq serve`
/// uses this: a page that may be announced on the LAN must not list local
/// repository paths, and a request must not start Git subprocesses.
pub fn collect_layers(config: &Config, storage: &dyn ObjectStorage) -> Result<Value> {
    collect_with(config, storage, 0, false)
}

/// Minimal observation for a separately authorized dashboard. Never scan Git,
/// read journals, contact a mirror, or expose a path, label or snapshot ID.
/// Presence of chunks is accounting, not digest verification or recovery proof.
pub fn collect_preservation(config: &Config, storage: &dyn ObjectStorage) -> Result<Value> {
    let mut guards = Vec::new();
    for name in layer::LAYERS {
        if let Some(guard) = layer::read_lock(config, name)? {
            guards.push(guard);
        }
    }
    let mut layers = Vec::new();
    for name in layer::LAYERS {
        let stats = layer::stats(storage, name).ok();
        let is_enabled = enabled(config, name)
            || (*name == "hypomnema" && stats.as_ref().is_some_and(|s| s.snapshots > 0));
        let state = match &stats {
            None => "unavailable",
            Some(_) if !is_enabled => "disabled",
            Some(s) if s.missing_chunks > 0 => "incomplete",
            Some(s) if s.snapshots == 0 => "empty",
            Some(_) => "present",
        };
        layers.push(json!({
            "layer": name,
            "state": state,
            "mirror_configured": mirror_configured(config, name),
            "stats": stats.as_ref().map(|s| json!({
                "snapshots": s.snapshots,
                "logical_bytes": s.logical_bytes,
                "stored_bytes": s.stored_bytes,
                "missing_chunks": s.missing_chunks,
                "missing_bytes": s.missing_bytes,
                "orphan_bytes": s.orphan_bytes,
            })),
        }));
    }
    drop(guards);
    for row in &layers {
        if let Some(stats) = row["stats"].as_object() {
            anyhow::ensure!(
                stats
                    .values()
                    .all(|n| n.as_u64().is_some_and(|n| n <= 9_007_199_254_740_991)),
                "preservation accounting exceeds the interoperable integer range"
            );
        }
    }
    Ok(json!({
        "schema": "rbq.preservation-observation.v1",
        "observed_at": Utc::now().to_rfc3339(),
        "layers": layers,
    }))
}

#[cfg(unix)]
struct PublicationLock(fs::File);

#[cfg(unix)]
impl Drop for PublicationLock {
    fn drop(&mut self) {
        // Closing our descriptor is not enough if a concurrent subprocess
        // inherited the same open-file description between fork and exec.
        // Release explicitly, including on early error returns.
        let _ = self.0.unlock();
    }
}

/// Collect and atomically publish to an explicitly chosen private report directory.
/// No storage directory or state is created; a failed collection leaves the
/// previous report intact so a reader can identify it as stale.
#[cfg(unix)]
pub fn publish_preservation(
    config: &Config,
    storage: &dyn ObjectStorage,
    directory: &std::path::Path,
) -> Result<Value> {
    use std::{io::Write, os::unix::fs::PermissionsExt};

    anyhow::ensure!(
        directory.is_absolute()
            && directory
                .file_name()
                .is_some_and(|name| name == "rbq-preservation"),
        "use an absolute dedicated directory named rbq-preservation"
    );
    let meta = fs::symlink_metadata(directory)?;
    anyhow::ensure!(
        meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
        "preservation directory must be a real private directory (chmod 700)"
    );
    // Serialize publishers across collection and replacement. The operator
    // must keep the directory and its ancestors under trusted ownership.
    let lock = fs::File::open(directory)?;
    lock.try_lock().map_err(|_| {
        anyhow::anyhow!("another preservation publisher is active or locking is unsupported")
    })?;
    let lock = PublicationLock(lock);
    let target = directory.join("preservation.json");
    match fs::symlink_metadata(&target) {
        Ok(meta) => anyhow::ensure!(meta.is_file(), "refusing non-regular preservation target"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let report = collect_preservation(config, storage)?;
    let bytes = serde_json::to_vec_pretty(&report)?;
    anyhow::ensure!(bytes.len() < 16_384, "preservation report exceeds 16 KiB");
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(&bytes)?;
    temporary.write_all(b"\n")?;
    temporary.as_file().sync_all()?;
    temporary.persist(target)?;
    lock.0.sync_all()?;
    Ok(report)
}

#[cfg(not(unix))]
pub fn publish_preservation(
    _config: &Config,
    _storage: &dyn ObjectStorage,
    _directory: &std::path::Path,
) -> Result<Value> {
    anyhow::bail!("atomic preservation publication currently requires Unix")
}

fn collect_with(
    config: &Config,
    storage: &dyn ObjectStorage,
    detail: u8,
    git: bool,
) -> Result<Value> {
    // Hold shared locks while reading every layer, then release before the
    // (potentially slower) Git inventory walk.
    let mut guards = Vec::new();
    for name in layer::LAYERS {
        if let Some(guard) = layer::read_lock(config, name)? {
            guards.push(guard);
        }
    }

    let mut layers = Vec::new();
    let mut occupied_bytes = 0_u64;
    let mut pending_bytes = 0_u64;
    let mut logical_bytes = 0_u64;
    let mut synced = 0_usize;
    let mut attention = 0_usize;
    let mut local_only = 0_usize;
    let mut disabled = 0_usize;

    for name in layer::LAYERS {
        let stats = layer::stats(storage, name).ok();
        // Hypomnema has no local publisher or switch: it counts as enabled
        // once a handoff is present.
        let is_enabled = enabled(config, name)
            || (*name == "hypomnema" && stats.as_ref().is_some_and(|s| s.snapshots > 0));
        let configured = mirror_configured(config, name);
        let evidence = if configured {
            mirror_evidence(config, name)
        } else {
            None
        };
        let mirror = if !configured {
            "not-configured"
        } else if evidence.is_some() {
            "verified"
        } else {
            "unverified"
        };
        let (state, mut reason) = layer_status(is_enabled, stats.as_ref(), mirror);
        if let Some(stats) = &stats {
            if stats.orphan_chunks > 0 && detail >= 2 {
                reason = Some(format!(
                    "{} orphan chunk(s), {} bytes reclaimable by prune",
                    stats.orphan_chunks, stats.orphan_bytes
                ));
            }
            // stored_bytes already includes orphan chunks; do not count them twice.
            occupied_bytes = occupied_bytes.saturating_add(stats.stored_bytes);
            pending_bytes = pending_bytes.saturating_add(stats.missing_bytes);
            logical_bytes = logical_bytes.saturating_add(stats.logical_bytes);
        }
        match state {
            "synced" => synced += 1,
            "disabled" => disabled += 1,
            "local-only" => local_only += 1,
            _ => attention += 1,
        }
        let stats_value = stats.as_ref().map(|stats| {
            json!({
                "snapshots": stats.snapshots,
                "logical_bytes": stats.logical_bytes,
                "stored_chunks": stats.stored_chunks,
                "stored_bytes": stats.stored_bytes,
                "orphan_chunks": stats.orphan_chunks,
                "orphan_bytes": stats.orphan_bytes,
                "missing_chunks": stats.missing_chunks,
                "missing_bytes": stats.missing_bytes,
                "latest": stats.latest_created_at,
            })
        });
        layers.push(json!({
            "layer": name,
            "enabled": is_enabled,
            "state": state,
            "reason": reason,
            "mirror": mirror,
            "mirror_evidence": if detail >= 2 { evidence } else { None::<Value> },
            "stats": stats_value,
            "progress": progress(
                stats.as_ref().map_or(0, |s| s.logical_bytes),
                stats.as_ref().map_or(0, |s| s.missing_bytes),
            ),
        }));
    }
    drop(guards);

    let inventory = if git {
        inventory::discover(config)?
    } else {
        inventory::Inventory::default()
    };
    let mut repositories = Vec::new();
    let mut git_attention = 0_usize;
    for repo in &inventory.repositories {
        let (ahead, behind, state, reason) = git_repo_state(repo, config);
        if state == "attention" || state == "out-of-sync" {
            git_attention += 1;
        }
        let warnings = if detail >= 1 {
            repo.warnings.clone()
        } else {
            Vec::new()
        };
        repositories.push(json!({
            "path": repo.path,
            "branch": repo.branch,
            "head": repo.head,
            "dirty": repo.dirty,
            "ahead": ahead,
            "behind": behind,
            "state": state,
            "reason": reason,
            "permitted_remote": repo.remotes.iter().any(|remote| remote.permitted),
            "warnings": warnings,
        }));
    }
    if git_attention > 0 {
        attention = attention.saturating_add(git_attention);
    }

    let overall_state = if attention > 0 {
        "attention"
    } else if synced > 0 && pending_bytes == 0 {
        "synced"
    } else if local_only > 0 {
        "local-only"
    } else if disabled == layer::LAYERS.len() {
        "disabled"
    } else {
        "empty"
    };

    Ok(json!({
        "schema": "rbq.status.v1",
        "generated_at": Utc::now().to_rfc3339(),
        "rbq_home": config.rbq_home,
        "storage_root": config.storage.root,
        "backup": if config.backup.repository.is_some() || config.binaries.repository.is_some() {
            "configured (redacted)"
        } else {
            "not configured"
        },
        "overall": {
            "state": overall_state,
            "synced": synced,
            "attention": attention,
            "local_only": local_only,
            "disabled": disabled,
            "occupied_bytes": occupied_bytes,
            "pending_bytes": pending_bytes,
            "logical_bytes": logical_bytes,
            "progress": progress(logical_bytes, pending_bytes),
        },
        "layers": layers,
        "repositories": repositories,
        "issues": inventory.errors,
        "note": "Read-only. Shared layer locks prevent half-written snapshots; repository URLs are never shown.",
    }))
}

/// Explicit, path-free local projection for an authorized operator host.
/// Does not walk Git repositories, contact a backup target, or verify a restore.
/// The caller owns authorization and must not forward raw errors or local reports.
pub fn collect_operator_view(config: &Config, storage: &dyn ObjectStorage) -> Result<Value> {
    Ok(project_operator_status(&collect_layers(config, storage)?))
}

const OPERATOR_STATS: &[&str] = &[
    "snapshots",
    "logical_bytes",
    "stored_chunks",
    "stored_bytes",
    "orphan_chunks",
    "orphan_bytes",
    "missing_chunks",
    "missing_bytes",
];

fn operator_timestamp(value: &Value) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(value.as_str()?)
        .ok()
        .map(|date| date.with_timezone(&Utc).to_rfc3339())
}

// This is an allowlist, not a redaction pass over the private status report.
// Even when an internal field is added, it cannot become a wire field by default.
fn project_operator_status(raw: &Value) -> Value {
    // v1 is bounded to the six known native layers. External layers need an
    // explicit future contract and disclosure decision rather than automatic export.
    let known = ["mneme", "frog", "agenda", "git", "hypomnema", "binaries"];
    let rows = raw["layers"].as_array();
    let mut layers = Vec::new();
    let mut observed = 0;
    let mut needs_attention = false;
    for name in known {
        let row = rows
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item["layer"].as_str() == Some(name))
            })
            .unwrap_or(&Value::Null);
        let enabled = row["enabled"].as_bool();
        let stats = &row["stats"];
        let counts = OPERATOR_STATS
            .iter()
            .map(|&field| {
                (
                    field.to_string(),
                    json!(stats[field].as_u64().map(|n| n.to_string())),
                )
            })
            .collect::<serde_json::Map<String, Value>>();
        let has_stats = OPERATOR_STATS
            .iter()
            .all(|&field| stats[field].as_u64().is_some());
        if has_stats {
            observed += 1;
        }
        let state = match (enabled, has_stats, row["state"].as_str()) {
            (Some(false), _, Some("disabled")) => "disabled",
            (Some(true), true, Some("empty")) => "empty",
            (Some(true), true, Some("incomplete")) => "incomplete",
            (Some(true), true, Some("local-only")) => "local-only",
            (Some(true), true, Some("mirror-pending")) => "mirror-pending",
            // Native "synced" means local coverage and historical mirror
            // evidence, not that today's remote bytes can be restored.
            (Some(true), true, Some("synced")) => "mirror-recorded",
            _ => "unavailable",
        };
        let mirror = match row["mirror"].as_str() {
            Some("not-configured") => "not-configured",
            Some("unverified") => "unverified",
            Some("verified") => "recorded",
            _ => "unknown",
        };
        if state != "disabled" && (state != "mirror-recorded" || mirror != "recorded" || !has_stats)
        {
            needs_attention = true;
        }
        layers.push(json!({
            "layer": name,
            "enabled": enabled,
            "state": state,
            "mirror": mirror,
            "stats": if has_stats { Value::Object(counts) } else { Value::Null },
            "latest_snapshot_at": if has_stats { operator_timestamp(&stats["latest"]) } else { None },
        }));
    }
    let backup = match raw["backup"].as_str() {
        Some("configured (redacted)") => "configured",
        Some("not configured") => "not-configured",
        _ => "unknown",
    };
    json!({
        "schema": "rbq.preservation-status.v1",
        "source": "rbq-local",
        "observed_at": operator_timestamp(&raw["generated_at"]),
        "backup_configuration": backup,
        "coverage": {"observed_layers": observed, "total_layers": known.len()},
        "needs_attention": needs_attention,
        "restore_verification": "not-assessed",
        "layers": layers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn publication_lock_releases_even_with_an_inherited_file_description() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = fs::File::open(directory.path())?;
        file.try_lock()?;
        // dup and fork both retain the same locked open-file description.
        let inherited = file.try_clone()?;
        let guard = PublicationLock(file);
        let other = fs::File::open(directory.path())?;
        assert!(other.try_lock().is_err());
        drop(guard);
        other.try_lock()?;
        drop(inherited);
        Ok(())
    }

    #[test]
    fn operator_projection_never_exports_private_paths_or_claims_restore_success() {
        let native = json!({
            "generated_at": "2026-11-30T12:00:00Z",
            "backup": "configured (redacted)",
            "rbq_home": "/private/sentinel",
            "storage_root": "/private/sentinel",
            "repositories": [{"path": "/private/sentinel"}],
            "issues": ["private-sentinel"],
            "layers": [{
                "layer": "mneme",
                "enabled": true,
                "state": "synced",
                "mirror": "verified",
                "reason": "private-sentinel",
                "mirror_evidence": {"journal": "/private/sentinel"},
                "stats": {
                    "snapshots": 2, "logical_bytes": u64::MAX,
                    "stored_chunks": 1, "stored_bytes": 100,
                    "orphan_chunks": 0, "orphan_bytes": 0,
                    "missing_chunks": 0, "missing_bytes": 0,
                    "latest": "private-sentinel", "path": "/private/sentinel"
                }
            }]
        });
        let result = project_operator_status(&native);
        assert_eq!(result["schema"], "rbq.preservation-status.v1");
        assert_eq!(result["layers"][0]["state"], "mirror-recorded");
        assert_eq!(result["layers"][0]["mirror"], "recorded");
        assert_eq!(
            result["layers"][0]["stats"]["logical_bytes"],
            u64::MAX.to_string()
        );
        assert_eq!(result["layers"][0]["latest_snapshot_at"], Value::Null);
        assert_eq!(result["layers"][1]["state"], "unavailable");
        assert_eq!(result["layers"][1]["stats"], Value::Null);
        assert_eq!(result["coverage"]["observed_layers"], 1);
        assert_eq!(result["restore_verification"], "not-assessed");
        assert_eq!(result["needs_attention"], true);
        assert!(!result.to_string().contains("sentinel"));
    }

    #[test]
    fn progress_is_honest_for_empty_and_partial_data() {
        assert_eq!(progress(0, 0), 100.0);
        assert_eq!(progress(1000, 0), 100.0);
        assert_eq!(progress(1000, 250), 75.0);
        assert_eq!(progress(1000, 2000), 0.0);
    }

    #[test]
    fn disabled_layers_are_not_counted_as_synced() {
        let stats = layer::LayerStats {
            layer: "binaries".into(),
            snapshots: 1,
            latest_id: None,
            latest_created_at: None,
            logical_bytes: 100,
            stored_chunks: 1,
            stored_bytes: 100,
            orphan_chunks: 0,
            orphan_bytes: 0,
            missing_chunks: 0,
            missing_bytes: 0,
        };
        let (state, _) = layer_status(false, Some(&stats), "verified");
        assert_eq!(state, "disabled");
        let (state, _) = layer_status(true, Some(&stats), "unverified");
        assert_eq!(state, "mirror-pending");
    }
}
