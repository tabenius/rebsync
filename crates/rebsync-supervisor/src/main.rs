//! Embedders may use the library directly. This binary reads configuration and
//! credential references from environment; it has no token-bearing arguments.
use rebsync_supervisor::{
    Credential, Error, Grant, Instance, InstanceType, Supervisor, bind, serve,
};
use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bind: SocketAddr,
    #[serde(default)]
    allow_non_loopback: bool,
    instances: Vec<InstanceConfig>,
    #[serde(default)]
    clients: Vec<ClientConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstanceConfig {
    id: String,
    kind: String,
    root: PathBuf,
    #[serde(default)]
    observe_only: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientConfig {
    instance: String,
    credential_file: PathBuf,
    #[serde(default)]
    write: bool,
}
fn run() -> Result<(), Error> {
    if std::env::args_os().len() != 1 {
        return Err(Error::Configuration);
    }
    let path = std::env::var_os("REBSYNC_SUPERVISOR_CONFIG").ok_or(Error::Configuration)?;
    let file = std::fs::File::open(path).map_err(|_| Error::Configuration)?;
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.len() > 65536 {
        return Err(Error::Configuration);
    }
    let config: Config = serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
    let host = if let Some(path) = std::env::var_os("RBQ_HOST_TOKEN_FILE") {
        Credential::from_file(std::path::Path::new(&path))?
    } else {
        Credential::from_env("RBQ_HOST_TOKEN")?
    };
    let mut instances = Vec::new();
    let mut roots = std::collections::BTreeSet::new();
    for i in config.instances {
        let kind = match i.kind.as_str() {
            "rebekah" => InstanceType::Rebekah,
            "detcordon" => InstanceType::Detcordon,
            "wp-gatekeeper" => InstanceType::WpGatekeeper,
            _ => return Err(Error::Configuration),
        };
        let store = if i.observe_only {
            rbq_native::FsObjectStorage::open_read_only(&i.root)?
        } else {
            rbq_native::FsObjectStorage::open(&i.root)?
        };
        let root = std::fs::canonicalize(&i.root).map_err(|_| Error::Configuration)?;
        if roots
            .iter()
            .any(|other: &PathBuf| root.starts_with(other) || other.starts_with(&root))
        {
            return Err(Error::Configuration);
        }
        roots.insert(root);
        instances.push(Instance {
            id: i.id,
            kind,
            observe_only: i.observe_only,
            store: Arc::new(store),
        });
    }
    let mut clients = Vec::new();
    for c in config.clients {
        clients.push(Grant {
            credential: Credential::from_file(&c.credential_file)?,
            instance: c.instance,
            write: c.write,
        });
    }
    let supervisor = Supervisor::new(host, clients, instances)?;
    let runtime = tokio::runtime::Runtime::new().map_err(|_| Error::Configuration)?;
    // Keep the last supervisor Arc outside the runtime: FsObjectStorage owns a
    // synchronous runtime whose destructor must not run inside async execution.
    runtime.block_on(async {
        let listener = bind(config.bind, config.allow_non_loopback).await?;
        serve(listener, supervisor.clone(), async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|_| Error::StorageUnavailable)
    })
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
