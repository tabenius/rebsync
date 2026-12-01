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
