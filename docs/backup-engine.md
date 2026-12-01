# Backup engine boundary and native Rustic evaluation

Direction: prefer the embedded Rustic crates once their exact feature/version,
platform, credential and recovery gates pass; retain Restic CLI as an explicitly
selected independent recovery implementation. Do not retry an uncertain failed
write with a different engine, and never run mixed-engine prune/repair concurrently.
Existing production configuration stays on Restic for now.

The portable BackupEngine interface distinguishes backup, snapshot readability
and staged restoration. backup_observed binds the engine and full snapshot ID
to a readable snapshot/tree. The [observation schema](../contracts/backup-observation.v1.schema.json)
does not claim complete data verification, a specific remote location,
repository durability or independent recovery. Use an externally bound opaque
repository ID and a separately retained expected root for future recovery receipts.
The existing production backup wrapper is routed through ResticCli without
changing its configuration or repository format.

The separate experimental evaluation pins rustic_core 0.14.0 and
rustic_backend 0.8.0 (default features disabled, local backend only). It
implements the same trait, uses the published repository API and runs a
disposable Restic-initialized repository through Rustic backup, Restic
full data check and restore, then Restic backup and native Rustic restore.
It checks exact fixture bytes and file count; no production credential, prune,
network or restore into a live tree. Upstream API references:
https://docs.rs/rustic_core/0.14.0/rustic_core/
https://docs.rs/rustic_backend/0.8.0/rustic_backend/

CI targets Linux/macOS/Windows. The evaluation generates an isolated lockfile
for each run: direct versions are pinned but transitive reproducibility is
not established until a reviewed lockfile is committed. Android build,
remote S3/OpenDAL features, keyring/credential handling, cancellation, memory
budgets and independent remote recovery must pass before default selection.
The fixture is intentionally not a general tree-metadata restoration validator.

Run locally with restic installed:
    cargo run --manifest-path evaluations/backup-engine/Cargo.toml

## Independent comparison profile

The separate recovery inventory/comparison schemas and Rust API capture regular
files and directories (including empty directories) from a stable trusted
tree. Files are hashed in bounded blocks; symlinks/special files and
non-UTF8 paths fail closed. Capture the expected inventory before backup and
retain it independently. Compare with a separately restored tree; record
missing/extra/changed counts and both inventory identities. A matching
comparison describes file bytes and paths, not permissions, ownership, ACLs,
xattrs, sparse extents, application consistency, physical durability or
an independent machine. Bind repository ID, exact snapshot ID and selected
engine externally; those IDs are not credentials or trust declarations.

Inventory SHA-256 preimage: ASCII rbq.recovery-inventory.v1 plus NUL,
entry count u64 BE, then entries in lexicographic UTF-8 byte order:
path byte length u64 BE, UTF-8 relative path, one type byte (0 directory,
1 file); for file append size u64 BE and 64 ASCII lowercase SHA-256 hex.
No JSON formatting enters identity. Every non-root parent is present as a
directory. The receipt is an unsigned observation to be retained and later
linked into a signed substrate chain; it does not claim the capture occurred.
