use anyhow::Result;
use clap::{Args, Subcommand};
use rbq_native::repo_registry::{self, DirOptions, Source};
use rbq_native::repos::NativeHost;
use rbq_native::upstream::{self, Upstreams};
use std::collections::BTreeMap;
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
    /// Summarize branches and recent commits on GitHub and the fleet Forge for
    /// selected checkouts (all with no names). GitHub is only asked for refs.
    #[command(alias = "remotes")]
    Upstream(UpstreamArgs),
}

#[derive(Args)]
struct UpstreamArgs {
    /// Repository names/keys; every discovered checkout when omitted.
    repos: Vec<String>,
    /// GitHub base URL.
    #[arg(long, env = "RBQ_GITHUB_URL", default_value = "https://github.com")]
    github_url: String,
    /// Git credential helper for GitHub (private repositories); empty for none.
    #[arg(
        long,
        env = "RBQ_GITHUB_CREDENTIAL_HELPER",
        default_value = "!gh auth git-credential"
    )]
    github_credential_helper: String,
    /// Fleet Forge (Forgejo) base URL: https, or http on loopback.
    #[arg(long, env = "RBQ_FORGE_URL", default_value = "http://127.0.0.1:3300")]
    forge_url: String,
    /// Git credential helper for the Forge; defaults to the mirror state's read-token helper.
    #[arg(long, env = "RBQ_FORGE_CREDENTIAL_HELPER")]
    forge_credential_helper: Option<PathBuf>,
    /// GitHub owner -> Forge owner, repeatable (default tabenius=mirrors; others keep their name).
    #[arg(long = "forge-owner", value_name = "GITHUB=FORGE")]
    forge_owners: Vec<String>,
    /// Skip GitHub (offline; Forge only).
    #[arg(long, conflicts_with = "no_forge")]
    no_github: bool,
    /// Skip the Forge (GitHub only).
    #[arg(long)]
    no_forge: bool,
    /// Copy the Forge's branches into refs/rbq/forge/* first (loopback only),
    /// so ancestry and commit details are known without fetching from GitHub.
    #[arg(long)]
    fetch_forge: bool,
    /// Recent default-branch commits to show per repository.
    #[arg(long, default_value_t = 3)]
    commits: usize,
    /// Show every branch, not only those that differ.
    #[arg(long)]
    all_branches: bool,
    /// Repositories queried concurrently.
    #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u64).range(1..=32))]
    jobs: u64,
}

impl UpstreamArgs {
    fn upstreams(&self, timeout_seconds: u64) -> Result<Upstreams> {
        let mut owners = BTreeMap::from([("tabenius".to_string(), "mirrors".to_string())]);
        for pair in &self.forge_owners {
            let (gh, fj) = pair
                .split_once('=')
                .filter(|(a, b)| !a.is_empty() && !b.is_empty())
                .ok_or_else(|| anyhow::anyhow!("--forge-owner expects GITHUB=FORGE"))?;
            owners.insert(gh.to_string(), fj.to_string());
        }
        let forge_helper = self.forge_credential_helper.clone().or_else(|| {
            let default = std::env::var_os("HOME")
                .map(PathBuf::from)?
                .join(".local/state/github-forgejo/credential");
            default.is_file().then_some(default)
        });
        Ok(Upstreams {
            github: (!self.no_github).then(|| self.github_url.clone()),
            github_helper: self.github_credential_helper.clone(),
            forge: (!self.no_forge).then(|| self.forge_url.clone()),
            forge_helper,
            owners,
            fetch_forge: self.fetch_forge,
            commits: self.commits,
            timeout_seconds,
            jobs: self.jobs as usize,
        })
    }
}

fn print_upstream(report: &upstream::Report, all_branches: bool) {
    let s = crate::ui::sanitize;
    let short = |sha: &Option<String>| {
        sha.as_deref()
            .map_or("-".to_string(), |x| x[..x.len().min(9)].to_string())
    };
    let counts: Vec<String> = report
        .counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let errors: Vec<String> = [("github", &report.github), ("forge", &report.forge)]
        .iter()
        .filter_map(|(n, side)| {
            side.as_ref()?
                .error
                .as_ref()
                .map(|e| format!("{n} failed: {}", s(e)))
        })
        .collect();
    println!(
        "{}\t{}\tdefault={}\t{}{}",
        s(&report.checkout.name),
        report.status,
        s(report.default_branch.as_deref().unwrap_or("-")),
        counts.join(" "),
        if errors.is_empty() {
            String::new()
        } else {
            format!("\t{}", errors.join("; "))
        }
    );
    if let Some(reason) = &report.reason {
        println!("  {}", s(reason));
    }
    for b in &report.branches {
        if !all_branches && b.state == "in-sync" && b.local_ahead.unwrap_or(0) == 0 {
            continue;
        }
        let local = match (b.local_ahead, b.local_behind) {
            (Some(a), Some(z)) => format!(" local +{a}/-{z}"),
            _ if b.local.is_some() => format!(" local {}", short(&b.local)),
            _ => String::new(),
        };
        println!(
            "  {:<13} {:<40} github={} forge={}{}",
            b.state,
            s(&b.name),
            short(&b.github),
            short(&b.forge),
            local
        );
    }
    for c in &report.recent {
        println!(
            "  * {} {} {}  {}",
            &c.sha[..9],
            &c.date[..10.min(c.date.len())],
            s(&c.author),
            s(&c.subject)
        );
    }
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
        RepoAction::Upstream(up) => {
            let selected = if up.repos.is_empty() {
                repos
            } else {
                repo_registry::select(repos, &up.repos)?
            };
            let reports =
                upstream::summarize_all(selected, &up.upstreams(args.discovery.timeout_seconds)?)?;
            let attention = partial
                || reports.iter().any(|r| {
                    r.status != "ok"
                        || r.branches.iter().any(|b| {
                            !matches!(b.state, "in-sync" | "local-only")
                                || b.local_ahead.unwrap_or(0) > 0
                        })
                });
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema": "rbq.repos-upstream.v1", "needs_attention": attention,
                        "sources": source_reports, "repos": reports
                    }))?
                );
            } else {
                for report in &reports {
                    print_upstream(report, up.all_branches);
                }
            }
            return Ok(if attention { 2 } else { 0 });
        }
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
