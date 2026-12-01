//! Owner-launched, one-grant stdio worker. No listener or remote command API.
use anyhow::{Context, Result, ensure};
use rbq_rustic_evaluation::{RusticLocal, SnapshotFile};
use rustic_core::Credentials;
use serde::Deserialize;
use std::{io::Read, path::PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    schema: String,
    grant: String,
    repository: PathBuf,
    password_file: PathBuf,
    snapshot: String,
    path: String,
    #[serde(default)]
    framing: rbq_stream_wire::FramePolicy,
}
fn run() -> Result<()> {
    let config = std::env::args_os().nth(1).context("grant file required")?;
    ensure!(std::env::args_os().len() == 2, "one grant file required");
    let mut raw = Vec::new();
    std::fs::File::open(config)?.take(16385).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 16384, "grant too large");
    let grant: Grant = serde_json::from_slice(&raw)?;
    ensure!(grant.schema == "rbq.rustic-stream-grant.v1", "unknown grant schema");
    ensure!(grant.grant.len() == 32 && grant.grant.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')), "invalid grant");
    ensure!(grant.password_file.is_absolute(), "absolute password file required");
    let meta = std::fs::symlink_metadata(&grant.password_file)?;
    ensure!(meta.is_file() && meta.len() <= 4096, "invalid password file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(meta.permissions().mode() & 0o077 == 0, "password file must be private");
    }
    let mut raw_password = String::new();
    std::fs::File::open(&grant.password_file)?.take(4097).read_to_string(&mut raw_password)?;
    ensure!(raw_password.len() <= 4096, "password file too large");
    let password = raw_password.trim_end_matches(['\r', '\n']).to_owned();
    ensure!(!password.is_empty(), "empty password");
    let native = RusticLocal { repository: grant.repository, credentials: Credentials::Password(password) };
    let mut source = SnapshotFile::open(&native, &grant.snapshot, &grant.path)?;
    rbq_stream_wire::serve_one_with_policy(&mut std::io::stdin().lock(), &mut std::io::stdout().lock(), &grant.grant, &mut source, grant.framing)?;
    Ok(())
}
fn main() {
    if run().is_err() {
        // Do not leak credentials, paths or repository diagnostics to IPC.
        eprintln!("rustic stream worker failed");
        std::process::exit(1);
    }
}
