# Portable content sessions

The review-stage substrate WIT content-read and content-write resources now
have reusable synchronous Rust semantics in rebsync-core::sessions.
ReadSession opens a selected immutable recipe or chunk, validates the whole
original identity, and retains only the selected range. Caller credit is a
limit, not a required frame size; host budgets are explicit and a terminal
report is emitted once. ChunkStage reserves a bounded buffer and commits
only exact expected length/digest through the existing CAS. It never writes
a raw key, path or root. Failed or abandoned staging cannot publish a
new chunk; a backend failure after CAS publication is still a potential
unreferenced object and not a durability receipt. No new schema or digest.

These types are portable, not an actual WIT host adapter. A host must
independently authorize selected sources/writers, bound concurrent sessions
and operations, implement cancellation/quotas and define durability.
For larger-than-memory streams, a separately mediated staging backend is
needed. The synchronous ragbaz:host object store is not an async IndexedDB
or network API. Existing builder JS session semantics can be compared
against these types and gradually replaced with generated component glue.
