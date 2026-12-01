# Preservation observation

An operator may opt in to sharing a minimal read-only layer inventory:
`rbq --json status --preservation-export`. This opens an existing store without
creating it, does not scan Git or journals, and never contacts a mirror.
Exit 0 means the observation was collected without an incomplete/unavailable
layer; exit 2 carries a valid observation requiring attention; other nonzero
exits are collection failures. Nothing is published automatically.

The report follows `contracts/preservation-observation.v1.json`. A scheduler
may atomically replace a dedicated status file only after accepting the JSON
and exit code 0 or 2. Mount only that dedicated output directory read-only in a
consumer, never the rbq home, repositories, credentials or object store.
The consumer must separately authorize any remote visibility; layer counts
and byte totals are themselves private metadata. Do not treat a fresh report as
proof of restoration, verified backup, or remote synchronization.

## Atomic publication (Unix)

The optional native publication command is intended for a host-owned timer:

```sh
install -d -m 700 "$HOME/.local/state/rbq-preservation"
rbq --json status --preservation-export \
  --preservation-dir "$HOME/.local/state/rbq-preservation"
```

This explicitly writes only `preservation.json` in the existing dedicated
directory. The producer uses a directory lock, owner-only temporary file,
file sync, atomic replacement and directory sync. A concurrent producer or
failed collection leaves the preceding report intact; a durability error
after replacement is reported as an error and does not promise rollback.
Directory and ancestors must be trusted, and the mounted consumer must run
with a compatible UID. Do not chmod a private report world-readable. If a
timer is configured by the operator, treat exit 2 as a published observation
with attention, not a failed write; refresh approximately every minute.
The report is bounded to 16 KiB and JavaScript-safe integers. No timer is
installed or activated automatically, and no credentials are needed.
