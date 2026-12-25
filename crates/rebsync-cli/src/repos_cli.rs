use anyhow::Result;
use clap::{Args, Subcommand};
use rbq_native::repo_registry::{self, DirOptions, Source};
use rbq_native::repos::NativeHost;
use std::path::PathBuf;

#[derive(Args)]
pub struct RepoArgs {
    #[command(flatten)]
    discovery: DiscoveryArgs,
    #[command(subcommand)]
    command: RepoAction,
}

/// One set of discovery options for repo operations and context resolution.
#[derive(Args)]
pub struct DiscoveryArgs {
    /// Discovery source, repeatable: frog (CLI, default), frog:api, frog:URL,
    /// frog:unix:SOCKET (model API without a Frog process) or dir:PATH.
    #[arg(long = "source", global = true, value_name = "SOURCE")]
    sources: Vec<Source>,
    /// Deepest directory level walked by dir: sources.
    #[arg(long, global = true, default_value_t = 6)]
    max_depth: usize,
    /// Directory name or path skipped by dir: sources; repeatable.
    #[arg(long, global = true, value_name = "NAME_OR_PATH")]
    exclude: Vec<String>,
    /// Frog executable; uses its configured model server and local projection.
    #[arg(long, global = true, env = "RBQ_FROG_BINARY", default_value = "frog")]
    frog_binary: PathBuf,
    /// Override Frog's model workspace.
    #[arg(long, global = true)]
    frog_workspace: Option<String>,
    /// Root walked to find this box's checkouts of model API repositories.
    #[arg(long, global = true, env = "RAGBAZ_SRC_ROOT")]
    frog_root: Option<PathBuf>,
    /// Timeout for each Frog or Git subprocess.
    #[arg(long, global = true, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..))]
    timeout_seconds: u64,
}

impl DiscoveryArgs {
    pub fn sources(&self) -> Vec<Source> {
        if self.sources.is_empty() {
            vec![Source::Frog]
        } else {
            self.sources.clone()
        }
    }

    pub fn host(&self) -> NativeHost {
        NativeHost {
            frog_binary: self.frog_binary.clone(),
            frog_workspace: self.frog_workspace.clone(),
            frog_root: self.frog_root.clone(),
            dir: DirOptions {
                max_depth: self.max_depth,
                exclude: self.exclude.clone(),
            },
            timeout_seconds: self.timeout_seconds,
        }
    }
}
#[derive(Subcommand)]
enum RepoAction {
    /// Discover repositories from the selected sources and resolve their paths on this box.
    #[command(alias = "discover")]
    List,
    /// Pull selected repository names/keys, or every local checkout with --all.
    Pull {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        repos: Vec<String>,
        #[arg(long)]
        all: bool,
        /// Inspect and report the plan without fetching or changing checkouts.
        #[arg(long)]
        dry_run: bool,
    },
    /// Run git pull --ff-only in every available checkout from the selected sources.
    PullAll {
        #[arg(long)]
        dry_run: bool,
    },
}

pub fn run(args: &RepoArgs, json: bool, global_dry_run: bool) -> Result<i32> {
    let sources = args.discovery.sources();
    let host = args.discovery.host();
    let discovery = repo_registry::discover(&sources, &host)?;
    let partial = discovery.partial();
    if !json {
        for source in &discovery.sources {
            if let Some(error) = &source.error {
                eprintln!(
                    "source {} failed: {}",
                    crate::ui::sanitize(&source.source),
                    crate::ui::sanitize(error)
                );
            }
        }
    }
    let source_reports = discovery.sources;
    let repos = discovery.checkouts;
    let (names, dry_run) = match &args.command {
        RepoAction::List => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema": "rbq.repos.v1", "sources": source_reports,
                        "partial": partial, "repos": repos
                    }))?
                );
            } else {
                for repo in repos {
                    println!(
                        "{}\t{}\t{}\t{}",
                        crate::ui::sanitize(&repo.name),
                        crate::ui::sanitize(&repo.repo_key),
                        crate::ui::sanitize(
                            &repo
                                .path
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| repo
                                    .unavailable
                                    .unwrap_or_else(|| "unavailable".into()))
                        ),
                        crate::ui::sanitize(&repo.sources.join(","))
                    );
                }
            }
            return Ok(if partial { 2 } else { 0 });
        }
        RepoAction::Pull { repos, dry_run, .. } => (repos.as_slice(), *dry_run),
        RepoAction::PullAll { dry_run } => (&[][..], *dry_run),
    };
    let dry_run = dry_run || global_dry_run;
    let results = rbq_native::repos::pull(repos, names, dry_run, args.discovery.timeout_seconds)?;
    let attention = partial
        || results
            .iter()
            .any(|r| matches!(r.status.as_str(), "failed" | "skipped"));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema": "rbq.repo-pull.v1", "dry_run": dry_run,
                "needs_attention": attention, "sources": source_reports,
                "repos": results
            }))?
        );
    } else {
        for result in results {
            println!(
                "{}\t{}\t{}",
                result.status,
                crate::ui::sanitize(&result.checkout.name),
                crate::ui::sanitize(result.reason.as_deref().unwrap_or(""))
            );
        }
    }
    Ok(if attention { 2 } else { 0 })
}
