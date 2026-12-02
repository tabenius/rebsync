use anyhow::Result;
#[cfg(feature = "storage")]
use anyhow::ensure;
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct CiOutputsArgs {
    /// Explicit authorized local CAS root, opened read-only.
    #[arg(long)]
    storage_dir: PathBuf,
    /// Explicit CAS domain; never inferred from an output manifest.
    #[arg(long)]
    domain: String,
    /// Original CI outputs.json bytes.
    #[arg(long)]
    manifest: PathBuf,
    /// Private JSON object mapping exact output keys to recipe IDs.
    #[arg(long)]
    bindings: PathBuf,
    /// Maximum total declared output bytes to verify.
    #[arg(long, default_value_t = 268435456)]
    max_bytes: u64,
}

#[cfg(feature = "storage")]
pub fn run(args: &CiOutputsArgs) -> Result<i32> {
    use std::{collections::BTreeMap, io::Read, path::Path};
    fn read(path: &Path) -> Result<Vec<u8>> {
        ensure!(
            std::fs::symlink_metadata(path)?.file_type().is_file(),
            "select a regular input file"
        );
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(256 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 256 * 1024, "input exceeds byte budget");
        Ok(bytes)
    }
    let bytes = read(&args.manifest)?;
    let bindings: BTreeMap<String, String> = serde_json::from_slice(&read(&args.bindings)?)?;
    let storage = rbq_native::FsObjectStorage::open_read_only(&args.storage_dir)?;
    let report = rbq_native::ci_outputs::verify_ci_outputs(
        &storage,
        &args.domain,
        &bytes,
        &bindings,
        args.max_bytes,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(if report["not_bound"] == 0 && report["not_verified"] == 0 {
        0
    } else {
        2
    })
}

#[cfg(not(feature = "storage"))]
pub fn run(_args: &CiOutputsArgs) -> Result<i32> {
    anyhow::bail!("CI output verification requires the storage feature")
}
