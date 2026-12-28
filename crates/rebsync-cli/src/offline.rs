use anyhow::{Result, ensure};
use rbq_piece_store::{LocalRepository, PieceStore, Repository};
use rebsync_core::{cas::MAX_CHUNK_BYTES, wire::sha256_hex};
use rebsync_replica::{Checkpoints, Peer, RetryPolicy};
use serde_json::json;
use std::{
    io::{Read, Write},
    path::PathBuf,
};

#[derive(clap::Args)]
pub struct Args {
    /// Trusted private parent directory.
    #[arg(long)]
    directory: PathBuf,
    /// Repository UUID. Use a separate repository per authorization scope.
    #[arg(long)]
    repository: String,
    #[command(subcommand)]
    command: Operation,
}
#[derive(clap::Args)]
struct Item {
    #[arg(long)]
    domain: String,
    /// piece: or draft: followed by lowercase hexadecimal digits.
    id: String,
}
#[derive(clap::Subcommand)]
enum Operation {
    /// Read a new revision from stdin. Requires rbq --apply.
    Put {
        #[command(flatten)]
        item: Item,
        #[arg(long)]
        parent: Option<String>,
    },
    /// Read exactly the selected binding to stdout.
    Get {
        #[command(flatten)]
        item: Item,
        #[arg(long)]
        pin: String,
    },
    /// Inspect capabilities and all concurrent heads without writing.
    Inspect {
        #[command(flatten)]
        item: Item,
    },
    /// Exchange ALL objects with the same repository UUID at another trusted root.
    /// Both directories must already exist. Requires rbq --apply.
    Sync {
        #[arg(long)]
        peer: Option<PathBuf>,
        /// Use the enrolled RBQ_REPLICA_ENDPOINT and RBQ_REPLICA_TOKEN environment pair.
        #[arg(long, conflicts_with = "peer", required_unless_present = "peer")]
        enrolled: bool,
    },
}
pub fn run(args: &Args, apply: bool) -> Result<i32> {
    let write = matches!(args.command, Operation::Put { .. } | Operation::Sync { .. });
    ensure!(!write || apply, "mutating operations require rbq --apply");
    let id = &args.repository;
    let root = args.directory.canonicalize()?;
    let local = LocalRepository::open(&root, id, !write)?;
    let result = match &args.command {
        Operation::Sync { peer, enrolled } => {
            let (remote, scope): (Box<dyn rebsync_replica::Replica>, String) = if *enrolled {
                use rebsync_replica::{HttpReplica, Token, codec::CompressionPolicy};
                let endpoint = std::env::var("RBQ_REPLICA_ENDPOINT")?;
                ensure!(
                    endpoint.ends_with(&format!("/api/rbq/{id}")),
                    "endpoint repository mismatch"
                );
                let client = HttpReplica::connect(
                    &endpoint,
                    Token::from_env("RBQ_REPLICA_TOKEN")?,
                    true,
                    CompressionPolicy::Disabled,
                )?;
                (Box::new(client), sha256_hex(endpoint.as_bytes()))
            } else {
                let other = peer
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing peer"))?
                    .canonicalize()?;
                ensure!(other != root, "peer must differ from local root");
                (
                    Box::new(LocalRepository::open(&other, id, false)?),
                    sha256_hex(other.as_os_str().as_encoded_bytes()),
                )
            };
            let state = root.join(format!(".{id}-checkpoints"));
            let checkpoints = Checkpoints::open(&state)?;
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join(format!(".{id}-sync.lock")))?;
            lock.try_lock()
                .map_err(|_| anyhow::anyhow!("sync already active or locking unavailable"))?;

            let mut session = Peer::new(
                &scope,
                &local,
                remote.as_ref(),
                &checkpoints,
                RetryPolicy::default(),
            )?;
            let report = session.sync()?;
            json!({"before":report.before,"after":report.after,"pulled":report.pulled,"pushed":report.pushed,"last_good_at":session.checkpoint().last_good_at})
        }
        Operation::Put { item, .. } | Operation::Get { item, .. } | Operation::Inspect { item } => {
            let store = PieceStore::new(&local, &item.domain)?;
            let history = store.history(&item.id)?;
            let find = |digest: &str| {
                history
                    .revisions
                    .iter()
                    .find(|r| r.sha256() == digest)
                    .ok_or_else(|| anyhow::anyhow!("unknown revision"))
            };
            match &args.command {
                Operation::Put { parent, .. } => {
                    ensure!(history.complete, "incomplete history");
                    ensure!(
                        history.revisions.is_empty() || parent.is_some(),
                        "select a parent with --parent"
                    );
                    let mut data = Vec::new();
                    std::io::stdin()
                        .take(MAX_CHUNK_BYTES + 1)
                        .read_to_end(&mut data)?;
                    ensure!(data.len() as u64 <= MAX_CHUNK_BYTES, "input too large");
                    let pin = store.put_draft(
                        &item.id,
                        &data,
                        parent.as_deref().map(find).transpose()?,
                    )?;
                    ensure!(store.get(&item.id, &pin)? == data, "failed readback");
                    json!({"binding":pin,"payload_sha256":sha256_hex(&data),"verified":true})
                }
                Operation::Get { pin, .. } => {
                    std::io::stdout()
                        .lock()
                        .write_all(&store.get(&item.id, find(pin)?)?)?;
                    return Ok(0);
                }
                Operation::Inspect { .. } => {
                    json!({"repository":local.describe()?,"complete":history.complete,"heads":history.heads,"revisions":history.revisions})
                }
                _ => unreachable!(),
            }
        }
    };
    println!("{result}");
    Ok(0)
}
