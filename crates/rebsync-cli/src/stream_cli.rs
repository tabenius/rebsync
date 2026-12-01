//! Explicit local child IPC. No ambient service, path selection by the
//! child, overwrite, or unverified publication. The executable and grant
//! file are trusted owner-supplied absolute paths.
use anyhow::{Context, Result, ensure};
use clap::Args;
use rbq_stream_wire::{FramePolicy, Request, receive_with_policy, send_request_with_policy};
use std::{
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;

#[derive(Args)]
pub struct StreamArgs {
    #[arg(long)]
    worker: PathBuf,
    #[arg(long)]
    grant_file: PathBuf,
    #[arg(long)]
    grant: String,
    #[arg(long, default_value_t = 0)]
    offset: u64,
    #[arg(long)]
    length: u64,
    /// Independently known SHA-256 of this exact byte range.
    #[arg(long)]
    sha256: String,
    #[arg(long)]
    into: PathBuf,
    #[arg(long, default_value_t = 60)]
    timeout_seconds: u64,
    /// Maximum payload per data frame, explicitly matched to the worker grant.
    #[arg(long)]
    frame_data_bytes: Option<usize>,
    #[arg(long)]
    frame_metadata_bytes: Option<usize>,
    #[arg(long)]
    range_budget_bytes: Option<u64>,
}

pub fn run(args: &StreamArgs) -> Result<i32> {
    ensure!(
        args.worker.is_absolute() && args.worker.is_file(),
        "absolute trusted worker required"
    );
    ensure!(
        args.grant_file.is_absolute() && args.grant_file.is_file(),
        "absolute grant file required"
    );
    ensure!(
        (1..=600).contains(&args.timeout_seconds),
        "timeout outside 1..600 seconds"
    );
    ensure!(
        args.sha256.len() == 64
            && args
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "independent lowercase SHA-256 required"
    );
    let req = Request {
        schema: "rbq.stream-read.v1".into(),
        grant: args.grant.clone(),
        offset: args.offset,
        length: args.length,
    };
    let defaults = FramePolicy::default();
    let policy = FramePolicy {
        data_bytes: args.frame_data_bytes.unwrap_or(defaults.data_bytes),
        metadata_bytes: args.frame_metadata_bytes.unwrap_or(defaults.metadata_bytes),
        range_bytes: args.range_budget_bytes.unwrap_or(defaults.range_bytes),
    };
    policy.validate_request(&req)?;
    ensure!(!args.into.exists(), "destination exists");
    let parent = args
        .into
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let stage = tempfile::NamedTempFile::new_in(parent)?;
    let mut command = Command::new(&args.worker);
    command
        .arg(&args.grant_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().context("launch trusted stream worker")?;
    let mut input = child.stdin.take().context("worker stdin missing")?;
    let mut output = child.stdout.take().context("worker stdout missing")?;
    let expected = args.sha256.clone();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    // Own the private stage in the I/O thread. A timeout cannot publish it.
    // Wait for EOF after the terminal frame, so trailing bytes cannot be
    // silently accepted. The owner worker is not allowed to launch helpers.
    let task = std::thread::spawn(move || {
        let result = (|| -> Result<_> {
            send_request_with_policy(&mut input, &req, policy)?;
            drop(input);
            let mut stage = stage;
            let report =
                receive_with_policy(&mut output, &mut stage, &req, Some(&expected), policy)?;
            let mut trailing = [0; 1];
            ensure!(output.read(&mut trailing)? == 0, "trailing stream data");
            stage.as_file().sync_all()?;
            Ok((stage, report))
        })();
        let _ = tx.send(result);
    });
    let started = std::time::Instant::now();
    let timeout = Duration::from_secs(args.timeout_seconds);
    let status = child.wait_timeout(timeout);
    let remaining = timeout.saturating_sub(started.elapsed());
    let result = match status {
        Ok(Some(status)) if status.success() => rx
            .recv_timeout(remaining)
            .context("stream did not finish in time"),
        _ => Err(anyhow::anyhow!("stream worker failed or timed out")),
    };
    if result.is_err() {
        #[cfg(unix)]
        {
            // Fixed utility and numeric PID only; do not invoke a shell.
            let _ = Command::new("kill")
                .args(["-KILL", "--", &format!("-{}", child.id())])
                .status();
        }
        let _ = child.kill();
        let _ = child.wait();
        // Never block the caller on inherited pipes of a misbehaving child.
        // On process exit the OS closes them; no destination was published.
        return result.map(|_| 0);
    }
    let (stage, report) = result??;
    task.join()
        .map_err(|_| anyhow::anyhow!("stream I/O thread panicked"))?;
    stage
        .persist_noclobber(&args.into)
        .context("publish verified range")?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(0)
}
