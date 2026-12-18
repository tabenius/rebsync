# Preservation substrate: domain-scoped CAS v1

Status: additive, experimental local API; no existing data migration or network
exposure. This contract sits below formats and owner layers.

## Boundaries

| Level | Contract | Responsibility |
|---|---|---|
| S0 | ObjectStorage | Backend capabilities, opaque keys, conditional creation, range reads and typed errors |
| S1 | cas-chunk.v1 | Domain-scoped original-byte SHA-256 identity and bounded immutable chunks |
| S2 | Blob manifest (future) | Whole-byte identity, ordered chunk references, chunking profile, length and verified reconstruction |
| S3 | Artifact graph (future) | Format/media type, original manifests, dependency edges and required closure |
| S4 | Owner references (future) | Authorized roots, retention, versioning and disclosure |
| S5 | Replication/recovery evidence (future) | Verified destination bytes, independent recovery, policy and freshness |

S0 remains backend-owned; S1 is format-independent. S2–S5 are design
boundaries, not implemented wire contracts. Do not make storage semantics
depend on OCI, Git, Nix or a runtime. Do not share a storage identity with an
attestation, an owner authorization or a proof of restoration.

## S1 wire and addressing

The JSON schema is [cas-chunk.v1.schema.json](../contracts/cas-chunk.v1.schema.json).
The independent known-byte vector is [cas-chunk.v1.vectors.json](../contracts/cas-chunk.v1.vectors.json).
A reference consists of domain (32 lowercase hex characters), original-byte
SHA-256 (64 lowercase hex characters) and size (1..67108864 bytes).
The key is exactly:

    cas/v1/domains/<domain>/chunks/sha256/<first-two-digest-hex>/<digest>

The domain is an opaque identifier chosen by a trusted operator for one
deduplication and disclosure scope. Generate a random identifier on explicit
provisioning. It is not a secret, identity proof, ACL, or encryption key.
Never derive it from user names or accept a domain selected by an untrusted
request. Authorize the owner and selected root before resolving references.
Same bytes in the same domain share a key; distinct domains do not. Size is
checked but is not part of the key. An empty blob will have zero chunks in S2,
not an empty S1 chunk.

S1 accepts the original bytes of a chunk. No compression, encryption,
encoding or format normalization is implied. SHA-256 is over exactly those
bytes. ETags and metadata are not integrity proofs.

## Required backend behavior

Reads must support bounded ranges (half-open, exact length) and head size.
The CAS verifier streams in at most 1 MiB blocks, checks exact size and
SHA-256 and refuses mismatches. The public verified-read convenience method
buffers at most one 64 MiB chunk plus a read block; use verify when only
integrity is required. Backend allocations and transport bounds must be
tested independently.

Writes require atomic create-if-absent and bounded reads. A created object
or an existing winner is read back and verified before success. Corruption
is reported, never silently replaced. No delete, overwrite, prefix list,
arbitrary remote fetch or repair operation is exposed by the CAS view.
Backend capabilities must describe actual deployment behavior; a successful
read-back is not a durability guarantee. Do not provide multiwriter CAS on
FAT/exFAT or a backend that only supports check-then-rename. Such media need
an explicit, tested exclusive-writer adapter or read-only use.

An ObjectStorage handle can still mutate arbitrary objects. Use trusted
backend ownership, separate ACLs and exclusive publication discipline. CAS
domain checks are defense in depth, not tenant isolation. The new namespace
must not be exposed through existing peer/list or restic endpoints.

## S2 and encryption boundaries (next contracts)

A blob will have identity SHA-256 and original byte length, independent of
its chunk boundaries. Its immutable reconstruction recipe will include an
explicit chunker identifier, version and parameters and ordered chunk
references. Re-chunking creates a new recipe, not a new original-byte
identity. Initially use fixed-size chunking with explicit parameters for
reproducibility; evaluate content-defined chunking using measured workloads.
Chunk identity is distinct from whole-blob identity even for identical bytes.
Specify canonical recipe encoding and its digest before enabling replication.

Do not upload this plaintext-addressed namespace to untrusted storage. A
future sealed representation must separately define authenticated encryption,
key lifecycle, nonce handling, ciphertext identity and metadata privacy,
including the equality leakage caused by deterministic deduplication. Never
deduplicate across independent authorization/encryption domains. Until this
is implemented and independently audited, keep the existing encrypted restic
backup path: it owns its repository format and key management. Verify a
recovery from the encrypted remote repository in a clean destination.

## Migration and retention

Legacy `<layer>/v1/chunks/sha256/...` references and manifests stay valid,
including Mneme's distinct manifest shape. Old peer clients understand only
layer-local closure and retention; do not extend their admissible namespace.

1. Audit read-only legacy inventory, duplicates, integrity and dependencies.
2. Stage verified copies into a privately selected domain; preserve original
   manifests and bytes. Never delete or reinterpret v1 references.
3. Define S2–S4 and publish new immutable references only after all referenced
   chunks and required graph edges are verified. Preserve legacy fallback.
4. Negotiate versioned capabilities, explicit authorization and transfer
   closure before synchronizing shared objects; never broaden existing
   per-layer token scope.
5. Demonstrate offline recovery and encrypted S3/R2 recovery with independent
   fixtures and a clean device.
6. Only then consider opt-in retirement of legacy duplicates. Garbage
   collection must mark from every retained authorized root, protect in-flight
   publications and unknown roots, and fail closed on incomplete scans.
   Layer-local prune must never sweep shared chunks.

No automatic migration, garbage collection, configuration, peer publication,
or production switch is part of S1. Reusing an identical local chunk is not
proof that the containing artifact, snapshot or remote mirror is recoverable.

## S2 fixed-v1 reconstruction (implemented API)

The [recipe schema](../contracts/blob-recipe.v1.schema.json) and
[known-byte vector](../contracts/blob-recipe.v1.vectors.json) define the
first reconstruction profile. Domain, whole original-byte SHA-256, total
size, fixed chunk size and ordered validated chunk references are explicit.
The maximum is 262144 chunks and 64 MiB per chunk; default recommendation
4 MiB. Empty input has no chunks and the SHA-256 of empty bytes.

Recipe identity is SHA-256 over this exact binary concatenation: ASCII
`rbq.blob-recipe.v1\0fixed-v1\0` (NUL delimiters), 32 ASCII hex domain,
64 ASCII hex whole digest, then size, fixed chunk bytes and count as
unsigned 64-bit big-endian integers. For each ordered chunk append 64
ASCII hex digest and unsigned 64-bit big-endian length. JSON whitespace
and field order are not identity. Domains of all chunks must match, every
nonfinal chunk must have the configured length, and lengths sum exactly.
Whole digest is verified after reconstructing the ordered original bytes.
JSON Schema alone cannot enforce these arithmetic constraints.

`blob::ingest` reads one fixed chunk at a time, publishes via CAS and returns
the recipe; failure may leave unreferenced immutable chunks. It does not
publish an owner root or claim application consistency. `blob::verify`
checks all chunk and whole-file digests; `blob::restore_new` stages in an
existing trusted destination directory and never overwrites a target.
It does not claim directory durability, independent recovery or remote
verification. No v1 layer migration, remote endpoint or GC is enabled.

## Immutable reconstruction catalog and alternate chunk sources

Recipe objects are stored at
`cas/v1/domains/<domain>/recipes/sha256/<first-two>/<recipe-id>.json`.
The original bytes are reconstructed and verified before create-if-absent;
the winning recipe is bounded-read, parsed and identity-checked. Reuse
requires matching semantics, not byte-identical JSON formatting.
Catalog presence alone is not proof that chunks are still present.
The catalog has no roots, listing, mutation, retention or GC API.

`ChunkSource` separates verified original-byte retrieval from reconstruction;
the latter independently checks each returned length and digest and the
whole-blob digest. A later placement resolver can supply chunks from immutable
packs or encoded representations without changing the recipe. A new catalog
publication currently requires a complete loose CAS; an alternative source
cannot yet authorize publication. The CAS and catalog do not expose a network
endpoint or change legacy v1 readers.

## Explicit S0 guarantees

Every ObjectStorage implementation must declare all StorageCapabilities
fields; unknown limits are None, never unlimited. The memory backend and
native filesystem adapter support ranges and, on qualified media, exclusive
creation. Neither provides multi-object transactions, encryption at rest,
independent recovery or resumable publication at S0. Native filesystem
directory sync is best effort, and ordinary object-store writes do not prove
crash durability, so durable_publication is false. Owner-only permissions
are separate from confidentiality. Scoped wrappers forward the actual
backend's declaration; unavailable follow-storage reports no guarantees.
The old arch-none host ABI cannot convey newer fields and therefore reports
them conservatively.

CAS imposes its own 64 MiB chunk limit and verified reconstruction on top
of S0. A verified local read is not independent recovery. Backup engines,
remote replicas and transfer checkpoint protocols must declare their own
capabilities separately before a caller can rely on them.
