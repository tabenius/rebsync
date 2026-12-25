//! Presentation and choices over existing Frog/repository and Forge interfaces.
use anyhow::{Result, ensure};
use clap::Args;
use rbq_native::{context::Resolution, context_host as host, repo_registry::Checkout};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::PathBuf,
};

#[derive(Args)]
pub struct ContextArgs {
    #[command(flatten)]
    discovery: crate::repos_cli::DiscoveryArgs,
    /// Resolution only; never save choices or dispatch (normal mode is also read-only).
    #[arg(long)]
    dry_run: bool,
    /// Explicit checkout. Otherwise RBQ_REPO, enclosing checkout, or registry choice.
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Temporary provider override, using Forge's placement vocabulary.
    #[arg(long, value_parser = ["local", "github", "both"])]
    ci: Option<String>,
    /// Workflow basename; no implicit ci.yml/sole-workflow selection.
    #[arg(long)]
    workflow: Option<String>,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long)]
    require_kind: bool,
    /// Ask about unknown or ambiguous values; automatic on terminals without --json.
    #[arg(long, conflicts_with = "non_interactive")]
    interactive: bool,
    #[arg(long)]
    non_interactive: bool,
    /// Read remote placement through Forge. Default only reads its configured endpoints.
    #[arg(long)]
    online: bool,
    /// Forge executable override, not a new endpoint/configuration store.
    #[arg(long, env = "RBQ_FORGE_BINARY")]
    forge_binary: Option<PathBuf>,
}

fn choose(
    input: &mut impl BufRead,
    output: &mut impl Write,
    field: &str,
    choices: &[String],
    default: Option<&str>,
) -> Result<Option<String>> {
    writeln!(output, "Resolve {field} (q cancels):")?;
    for (i, choice) in choices.iter().enumerate() {
        writeln!(output, "  {}. {}", i + 1, crate::ui::sanitize(choice))?;
    }
    write!(output, "Value or choice number")?;
    if let Some(default) = default {
        write!(output, " [{}]", crate::ui::sanitize(default))?;
    }
    write!(output, ": ")?;
    output.flush()?;
    let mut line = String::new();
    let n = std::io::Read::take(&mut *input, 4098).read_line(&mut line)?;
    ensure!(line.len() <= 4096, "interactive answer exceeds 4096 bytes");
    let line = line.trim();
    if n == 0 || line == "q" {
        return Ok(None);
    }
    if line.is_empty() {
        return Ok(default.map(str::to_owned));
    }
    if let Ok(index) = line.parse::<usize>() {
        return Ok(index.checked_sub(1).and_then(|i| choices.get(i)).cloned());
    }
    ensure!(
        !line.chars().any(char::is_control),
        "control characters in answer"
    );
    Ok(Some(line.into()))
}

fn prompt(
    r: &mut Resolution,
    enabled: bool,
    field: &str,
    choices: &[String],
    default: Option<&str>,
) -> Result<()> {
    if enabled && r.value(field).is_none() {
        let value = choose(
            &mut io::stdin().lock(),
            &mut io::stderr().lock(),
            field,
            choices,
            default,
        )?;
        r.offer(field, value.as_deref(), "interactive");
    }
    Ok(())
}

fn observe(r: &mut Resolution, source: &str, state: &str, detail: &str) {
    r.observations
        .push(serde_json::json!({"source":source,"state":state,"detail":detail}));
}

fn workflow_names(root: &std::path::Path, provider: Option<&str>) -> Result<Vec<String>> {
    let mut directories = vec![root.join(".github/workflows")];
    if provider == Some("local") || provider == Some("both") {
        let forge = root.join(".forgejo/workflows");
        if forge.is_dir() {
            if provider == Some("both") {
                directories.push(forge);
            } else {
                directories = vec![forge];
            }
        }
    }
    let mut sets = Vec::new();
    for dir in directories {
        let mut names = Vec::new();
        match std::fs::read_dir(dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry?;
                    if entry.file_type()?.is_file()
                        && matches!(
                            entry.path().extension().and_then(|e| e.to_str()),
                            Some("yml" | "yaml")
                        )
                    {
                        names.push(
                            entry
                                .file_name()
                                .into_string()
                                .map_err(|_| anyhow::anyhow!("non-UTF-8 workflow name"))?,
                        );
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        sets.push(names);
    }
    let mut names = sets.remove(0);
    names.retain(|name| sets.iter().all(|set| set.contains(name)));
    names.sort();
    Ok(names)
}

pub fn run(
    args: &ContextArgs,
    json: bool,
    global_dry_run: bool,
    verbose: u8,
    config: &rbq_native::EffectiveConfig,
) -> Result<i32> {
    let terminal = io::stdin().is_terminal() && io::stderr().is_terminal();
    ensure!(
        !args.interactive || terminal,
        "--interactive requires terminal stdin and stderr"
    );
    let interactive = !args.non_interactive && terminal && (args.interactive || !json);
    let mut r = Resolution {
        dry_run: args.dry_run || global_dry_run,
        ..Resolution::default()
    };
    if std::env::var_os("RBQ_CONTEXT_FILE").is_some() {
        r.unresolved.insert("legacy_context".into(),
            "RBQ_CONTEXT_FILE is retired; use RBQ_REPO and the owning components, not context JSON.".into());
    }
    for file in &config.files {
        observe(
            &mut r,
            &file.display().to_string(),
            "observed",
            "existing rbq configuration",
        );
    }
    let timeout = config.config.command_timeout_seconds.min(30);
    let cwd = std::env::current_dir()?;
    let repo_env = std::env::var("RBQ_REPO").ok();
    let repo_arg = args.repo.as_ref().map(|p| p.to_string_lossy().into_owned());
    r.offer("repository", repo_arg.as_deref(), "argument");
    r.offer("repository", repo_env.as_deref(), "RBQ_REPO");
    if r.value("repository").is_none() {
        let root = host::git(&cwd, &["rev-parse", "--show-toplevel"], timeout)?;
        r.offer("repository", root.as_deref(), "current-directory fallback");
    }
    let mut selected = r.value("repository").map(|p| cwd.join(p));
    let registry_host = args.discovery.host();
    let discovery = host::repositories(
        &registry_host,
        &args.discovery.sources(),
        selected.as_deref(),
    );
    let mut checkouts = Vec::new();
    match discovery {
        Ok(discovery) => {
            for source in discovery.sources {
                observe(
                    &mut r,
                    &source.source,
                    if source.error.is_some() {
                        "unavailable"
                    } else {
                        "observed"
                    },
                    if source.error.is_some() {
                        "repository source failed; no replacement authority inferred"
                    } else {
                        "existing repository-discovery adapter"
                    },
                );
                if source.error.is_some() {
                    r.unresolved.insert(
                        "registry".into(),
                        "Selected repository source unavailable; inspect discovery configuration."
                            .into(),
                    );
                }
            }
            checkouts = discovery.checkouts;
        }
        Err(_) => {
            observe(
                &mut r,
                "repository registry",
                "unavailable",
                "existing discovery adapter failed",
            );
            r.unresolved.insert(
                "registry".into(),
                "Repository discovery failed; no identity guessed.".into(),
            );
        }
    }
    if selected.is_none() {
        let choices: Vec<_> = checkouts
            .iter()
            .filter_map(|c| c.path.as_ref())
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let default = if choices.len() == 1 {
            Some(choices[0].as_str())
        } else {
            None
        };
        // A sole registry entry is a suggestion, not an unattended active context.
        prompt(&mut r, interactive, "repository", &choices, default)?;
        selected = r.value("repository").map(|p| cwd.join(p));
    }
    let mut root = None;
    let mut upstream = None;
    if let Some(path) = selected {
        let top = if path.is_dir() {
            host::git(&path, &["rev-parse", "--show-toplevel"], timeout)?
        } else {
            None
        };
        if let Some(top) = top {
            let top = PathBuf::from(top).canonicalize()?;
            r.fields.get_mut("repository").unwrap().value = top.to_string_lossy().into_owned();
            let matches: Vec<&Checkout> = checkouts
                .iter()
                .filter(|c| {
                    c.path.as_ref().and_then(|p| p.canonicalize().ok()).as_ref() == Some(&top)
                })
                .collect();
            if matches.len() == 1 {
                r.offer(
                    "repository_key",
                    Some(&matches[0].repo_key),
                    &matches[0].sources.join(","),
                );
                r.offer(
                    "repository_name",
                    Some(&matches[0].name),
                    &matches[0].sources.join(","),
                );
            } else {
                r.unresolved.insert(
                    "repository_key".into(),
                    "Selected checkout has no unique identity in the requested repository sources."
                        .into(),
                );
            }
            let commit = host::git(&top, &["rev-parse", "--verify", "HEAD^{commit}"], timeout)?;
            r.offer("commit", commit.as_deref(), "Git HEAD observed now");
            let branch = host::git(
                &top,
                &["symbolic-ref", "--quiet", "--short", "HEAD"],
                timeout,
            )?;
            r.offer(
                "branch",
                branch.as_deref(),
                "Git symbolic HEAD observed now",
            );
            if let Some(origin) = host::git(&top, &["remote", "get-url", "origin"], timeout)? {
                upstream = host::github_repository(&origin);
                r.offer(
                    "upstream_repository",
                    upstream.as_deref(),
                    "GitHub origin parsed for Forge API",
                );
            }
            root = Some(top);
        } else {
            r.unresolved.insert(
                "repository".into(),
                "Selected checkout is unavailable; no fallback attempted.".into(),
            );
        }
    }
    r.offer("ci", args.ci.as_deref(), "argument");
    r.offer("workflow", args.workflow.as_deref(), "argument");
    r.offer("kind", args.kind.as_deref(), "argument");
    let forge = host::forge_context(
        args.forge_binary.as_deref(),
        &PathBuf::from(&config.config.fleet.root),
        upstream.as_deref(),
        args.online,
        timeout,
    );
    if let Ok(forge) = forge {
        let source = forge["source"]
            .as_str()
            .unwrap_or("Forge endpoint authority");
        observe(
            &mut r,
            source,
            "observed",
            "Forge context projection; no copied endpoint configuration",
        );
        let placement = &forge["placement"];
        let state = placement["state"].as_str().unwrap_or("unknown");
        observe(
            &mut r,
            "Forge placement",
            state,
            "owned by Forge; --online requests a live placement read",
        );
        if state == "observed" {
            r.offer(
                "ci",
                placement["document"]["target"].as_str(),
                "Forge observed placement",
            );
        } else if args.online {
            r.unresolved.insert(
                "placement".into(),
                "Online placement was not observed; no fallback inferred.".into(),
            );
        }
        if !args.online {
            r.offer(
                "ci",
                forge["default_target"].as_str(),
                "Forge configured-endpoint preference (not health or placement)",
            );
        }
        let available: Vec<String> = forge["endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|e| match e["id"].as_str() {
                Some("fleet-forge") => Some("local".into()),
                Some("github") => Some("github".into()),
                _ => None,
            })
            .collect();
        prompt(
            &mut r,
            interactive,
            "ci",
            &available,
            available.first().map(String::as_str),
        )?;
        let ids: &[&str] = match r.value("ci") {
            Some("local") => &["fleet-forge"],
            Some("github") => &["github"],
            Some("both") => &["fleet-forge", "github"],
            _ => &[],
        };
        if ids.is_empty() {
            r.unresolved
                .insert("ci".into(), "No recognised Forge placement target.".into());
        }
        for id in ids {
            let endpoint = forge["endpoints"]
                .as_array()
                .and_then(|list| list.iter().find(|e| e["id"] == *id));
            let field = format!("endpoint.{id}");
            r.offer(&field, endpoint.and_then(|e| e["api_url"].as_str()), source);
            r.require(
                &field,
                "Selected endpoint is absent from Forge's configured registry.",
            );
        }
    } else {
        observe(
            &mut r,
            "Forge context",
            "unavailable",
            "Forge CLI missing, incompatible, or unable to read its configuration",
        );
        r.unresolved.insert(
            "ci_authority".into(),
            "Forge context unavailable; no endpoint invented.".into(),
        );
    }
    if let Some(root) = &root {
        let names = workflow_names(root, r.value("ci"))?;
        observe(
            &mut r,
            "workflow files",
            if names.is_empty() {
                "absent"
            } else {
                "observed"
            },
            "filenames only; input and dispatch contracts not inferred",
        );
        let default = if names.len() == 1 {
            Some(names[0].as_str())
        } else {
            None
        };
        prompt(&mut r, interactive, "workflow", &names, default)?;
        if let Some(name) = r.value("workflow")
            && !names.iter().any(|n| n == name)
        {
            r.unresolved.insert(
                "workflow".into(),
                "Workflow must exist for all selected providers.".into(),
            );
        }
    }
    if args.require_kind {
        prompt(&mut r, interactive, "kind", &[], None)?;
        r.require("kind", "Target kind not bound; no guessed input default.");
    }
    for field in ["repository", "repository_key", "commit", "ci", "workflow"] {
        r.require(
            field,
            "Required context unresolved; select explicitly or restore its owning component.",
        );
    }
    r.locally_resolved = r.unresolved.is_empty();
    if verbose > 0 {
        eprintln!(
            "context: arguments > inherited RBQ_REPO > component authorities > directory fallback; dry_run={}",
            r.dry_run
        );
        for observation in &r.observations {
            eprintln!("context: {}", crate::ui::sanitize(&observation.to_string()));
        }
        for candidate in &r.candidates {
            if verbose > 1 || candidate.selected {
                eprintln!(
                    "context: {} {}={} from {}: {}",
                    if candidate.selected {
                        "selected"
                    } else {
                        "skipped"
                    },
                    candidate.field,
                    crate::ui::sanitize(&candidate.value),
                    crate::ui::sanitize(&candidate.source),
                    candidate.reason
                );
            }
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        if r.dry_run {
            eprintln!("DRY RUN — read-only context resolution");
        }
        for (field, binding) in &r.fields {
            println!(
                "{field}\t{}\t({})",
                crate::ui::sanitize(&binding.value),
                crate::ui::sanitize(&binding.source)
            );
        }
        for (field, reason) in &r.unresolved {
            eprintln!("unresolved {field}: {reason}");
        }
        eprintln!("Local bindings only; not permission or readiness to dispatch.");
    }
    Ok(if r.locally_resolved { 0 } else { 2 })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn choices_defaults_and_eof() {
        let choices = vec!["local".into(), "github".into()];
        for (input, expected) in [
            ("2\n", Some("github")),
            ("\n", Some("local")),
            ("", None),
            ("q\n", None),
            ("9\n", None),
        ] {
            assert_eq!(
                choose(
                    &mut input.as_bytes(),
                    &mut Vec::new(),
                    "ci",
                    &choices,
                    Some("local")
                )
                .unwrap()
                .as_deref(),
                expected
            );
        }
    }
}
