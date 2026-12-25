//! Context I/O delegates repository identity to the existing registry adapter
//! and CI configuration/placement to Forge. No independent configuration store.
use crate::{process, repo_registry, repos::NativeHost};
use anyhow::{Context, Result, ensure};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub fn git(path: &Path, args: &[&str], timeout: u64) -> Result<Option<String>> {
    let mut command = process::git(path);
    // Ambient Git overrides must not redirect an explicitly selected checkout.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    command.env("GIT_TERMINAL_PROMPT", "0").args(args);
    let output = process::run(&mut command, timeout, None)?;
    if !output.success {
        return Ok(None);
    }
    Ok(Some(String::from_utf8(output.stdout)?.trim().to_owned()))
}

pub fn repositories(
    host: &NativeHost,
    sources: &[repo_registry::Source],
    selected: Option<&Path>,
) -> Result<repo_registry::Discovery> {
    // Scope the API's existing local projection to the selected checkout when
    // no scan root was explicitly supplied. Avoid a whole-fleet directory walk.
    let scoped = NativeHost {
        frog_binary: host.frog_binary.clone(),
        frog_workspace: host.frog_workspace.clone(),
        frog_root: host
            .frog_root
            .clone()
            .or_else(|| selected.map(Path::to_path_buf)),
        dir: host.dir.clone(),
        timeout_seconds: host.timeout_seconds,
    };
    repo_registry::discover(sources, &scoped)
}

pub fn github_repository(origin: &str) -> Option<String> {
    let path = origin
        .strip_prefix("https://github.com/")
        .or_else(|| origin.strip_prefix("git@github.com:"))?;
    let path = path.strip_suffix(".git").unwrap_or(path);
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() != 2
        || parts.iter().any(|part| {
            part.is_empty()
                || !part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
    {
        return None;
    }
    Some(path.to_owned())
}

pub fn forge_context(
    binary: Option<&Path>,
    fleet_root: &Path,
    repository: Option<&str>,
    online: bool,
    timeout: u64,
) -> Result<serde_json::Value> {
    let installed = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|p| p.join("forge"))
            .find(|p| p.is_file())
    });
    let mut command = if let Some(binary) = binary {
        let mut command = Command::new(binary);
        command.args(["--json", "ci", "context"]);
        command
    } else if let Some(binary) = installed {
        let mut command = Command::new(binary);
        command.args(["--json", "ci", "context"]);
        command
    } else {
        // Existing rbq fleet.root locates the owning component, not a copied
        // endpoint file. The same Forge parser owns this fallback entry point.
        let script: PathBuf = fleet_root.join("artifacts/Forge/ci/forge_ci.py");
        ensure!(
            script.is_file(),
            "Forge CLI unavailable under PATH or configured fleet.root"
        );
        let mut command = Command::new("python3");
        command.arg(script).arg("context");
        command
    };
    if let Some(repository) = repository {
        command.arg(repository);
    }
    if online {
        command.arg("--online");
    }
    let output = process::run(&mut command, timeout, None).context("query Forge context")?;
    ensure!(
        output.success,
        "Forge context unavailable or CLI does not support context"
    );
    ensure!(
        output.stdout.len() <= 1024 * 1024,
        "Forge context response exceeds 1 MiB"
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    ensure!(
        value["schema"] == "ragbaz.forge.context/1",
        "unexpected Forge context schema"
    );
    Ok(value)
}
