# Portable Data Foundations — Fleet Survey (ragbaz/rebsync worktree)

## 1) Portable core abstractions (`rebsync-core`): what exists, exact invariants

### Takeaway
`rebsync-core` is the portable rules/model crate (wasm32-wasip2 + wasm32-unknown-unknown). It defines: `ObjectStorage` contract + `MemoryObjectStorage`; CAS (domain-scoped immutable chunks, verify-on-read/put); raw packs + indices + publish flow; blob recipes (fixed-chunk, verified ingest/reconstruct/restore/publish catalog); physical placement hints (raw loose/pack slices, verified reads); destination-bound transfer intents/checkpoints; deterministic evacuation planner; backup orchestration traits/observation validation; recovery inventory + comparison; ed25519 substrate receipts + receipt log anchors; credential descriptors/policy + file-store helper types in core; portable repo registry model (sources/endpoints/merge/discovery trait) and peer config model (parse/validate/redaction). Invariants are enforced via strict validation (hex lengths, bounds, `deny_unknown_fields`, schema strings, domain binding, required capabilities, SHA-256 preimage IDs). Core does not do I/O/network/processes.

Key files (exact paths):
- `crates/rebsync-core/src/lib.rs` (module list, crate intent).
- `crates/rebsync-core/Cargo.toml` (features: default none, optional `unit-core` pulls pinned `ragbaz-unit-core`).
- `crates/rebsync-core/src/storage.rs` (ObjectKey/prefix rules, caps, trait, MemoryObjectStorage, errors).
- `crates/rebsync-core/src/cas.rs` (domain/chunk validation, CAS put/read/verify, ChunkSource).
- `crates/rebsync-core/src/pack.rs` (RawPackIndex validation/id/keys/placements/verify/publish).
- `crates/rebsync-core/src/placement.rs` (RawPlacement, Location, verify resolution + read_verified).
- `crates/rebsync-core/src/blob.rs` (BlobRecipe, ingest/reconstruct/verify/restore_new, RecipeStore).
- `crates/rebsync-core/src/transfer.rs` (Intent, PrefixCheckpoint, Transfer receive/checkpoint).
- `crates/rebsync-core/src/evacuation.rs` (request/plan types, cost/limits, planner logic scaffold present).
- `crates/rebsync-core/src/backup.rs` (EngineKind, snapshot id validation, SnapshotObservation, BackupEngine trait, backup_observed).
- `crates/rebsync-core/src/recovery.rs` (Inventory capture/digest, RecoveryComparison, compare).
- `crates/rebsync-core/src/receipt.rs` (Event, ReceiptBody id/sign/verify, SignedReceipt, ReceiptCheckpoint, ReceiptLog).
- `crates/rebsync-core/src/credentials.rs`, `crates/rebsync-core/src/credentials/files.rs` (Secret, Descriptor/permits, StoreError, CredentialStore trait, file store helpers/sealer types described in code/comments).
- `crates/rebsync-core/src/repo_registry.rs` (Endpoint/Source parse/display, DirOptions, Checkout/PullResult/Discovery, Host trait, discover merge rules).
- `crates/rebsync-core/src/peer_config.rs` (PeerConnection, PeerConfig, PeerCatalog, name/connection validation, redaction).
- `crates/rebsync-core/src/rbq_contract.rs` (shared RBQ repo wire constants/validators; re-exports storage key validators).
- `crates/rebsync-core/src/wire.rs` (bounded reads, sha256 hex, base64, owner-only checks, secret file read, percent-encode).

### Cited Findings (concrete invariants)
- **Storage (`storage.rs`)**: `MAX_KEY_BYTES=1024`, `MAX_SEGMENT_BYTES=255`. `ObjectKey::parse`: non-empty, <=1024 bytes, no leading/trailing `/`, split by `/` with `validate_segment` rejecting empty, `.`/`..`, len>255, chars outside ASCII alnum/dot/dash/underscore. `validate_prefix`: empty allowed or no leading `/`, at most one trailing `/`, same segment rules, <=1024 bytes. `ObjectMeta{key,size,last_modified,etag}` (etag opaque). `PutOutcome::{Created,AlreadyExists}`. `StorageCapabilities{atomic_create_if_absent,owner_only_permissions,durable_publication,range_reads,raw_prefix_listing,max_key_bytes}`. Errors: `InvalidKey,NotFound,AlreadyExists,PermissionDenied,Unavailable,Corrupt,Unsupported,Backend`. Trait methods: `capabilities, put, put_if_absent, get, get_range, head, list_prefix(prefix,limit==0=>no explicit limit), delete` (deletion not for propagation), default `put_if_absent_file` reads whole file. `MemoryObjectStorage` is portable in-memory (atomic/ranged; no durable publication claim).
- **CAS (`cas.rs`)**: domain must be 32 lowercase hex (`validate_domain`). `ChunkRef` (deny unknown, deserialized via `try_from RawChunkRef`) requires domain 32 hex, sha256 64 hex, size `1..=MAX_CHUNK_BYTES` (64 MiB). Key: `cas/v1/domains/{domain}/chunks/sha256/{sha256[0..2]}/{sha256}`. `Cas::new` validates domain; holds `&dyn ObjectStorage`+domain. Requires `range_reads`; head size must match; reads in 1 MiB blocks, streams SHA-256, returns `Corrupt` on size/digest mismatch. `read_verified` returns bytes only after full verify (bounded memory pattern described). `put` requires `atomic_create_if_absent && range_reads`, size 1..=64 MiB, computes digest, create-if-absent flow then re-verifies winning bytes (race-safe), returns `ChunkPut{reference,created}`. `ChunkSource` trait `domain()+read_chunk`.
- **Packs (`pack.rs`)**: `MAX_PACK_BYTES=64MiB, MAX_PACK_CHUNKS=4096, MAX_INDEX_BYTES=1MiB, BLOCK=1MiB`. `RawPackIndex` schema `rbq.raw-pack.v1` (deny unknown): validates domain via `ChunkRef::new(...,1)`, size 1..=64MiB, chunk count 1..=4096, all chunks same domain, no duplicate sha, sum sizes==size (no overflow). `id()` SHA-256 over preimage: `"rbq.raw-pack.v1\0"+domain+sha256+size_be+chunks.len_be + (sha256+size_be)*n`. Pack key `.../packs/sha256/{packsha[..2]}/{packsha}`; index key `.../pack-index/sha256/{id[..2]}/{id}.json`. `placements(store)` yields `RawPlacement` schema `rbq.raw-placement.v1` with `Location::Pack{sha256,size,offset}`. `verify` requires range reads, head size match, streams pack, checks whole and per-chunk digests. `publish` requires atomic create+range reads, writes temp pack in caller staging dir, verifies, publishes pack if absent, writes index via `put_if_absent`, re-reads and compares (including `id()`) before success.
- **Placement (`placement.rs`)**: `RawPlacement` schema `rbq.raw-placement.v1`, store validated via `ChunkRef::new(store,chunk.sha256(),1)`, must match selected store/domain. `Location::Loose|Pack{sha256,size,offset}`; pack bounds `size>0 && size<=1024*MAX_CHUNK_BYTES`, slice `offset+chunk.size<=size`, pack key `cas/v1/domains/{domain}/packs/sha256/{sha256[..2]}/{sha256}`. `read_verified` requires range reads, head size match, reads exact slice in 1 MiB blocks, SHA-256 slice; mismatch => `StorageError::Corrupt("placement content mismatch")`.
- **Blob recipes (`blob.rs`)**: `MAX_RECIPE_CHUNKS=262144, MAX_RECIPE_BYTES=64MiB, DEFAULT_CHUNK_BYTES=4MiB`. `BlobRecipe` schema `rbq.blob-recipe.v1` (deny unknown). `validate()`: schema, domain/sha validated via `ChunkRef::new(domain,sha256,1)`, chunk_bytes 1..=64MiB, count bounds, `count==ceil(size/chunk_bytes)==chunks.len()`, each chunk same domain and size == expected fixed tail, sums align; empty blob requires SHA-256 of empty. `recipe_id()` SHA-256 preimage: `"rbq.blob-recipe.v1\0fixed-v1\0"+domain+sha256+size_be+chunk_bytes_be+count_be + (chunk.sha256+chunk.size_be)*n`. `from_json` <=64MiB + validate. `ingest` validates chunk_bytes, streams fixed buffers, publishes chunks via `Cas::put`, computes whole SHA. `reconstruct/verify/restore_new` (temp+sync+persist noclobber). `RecipeStore`: keys `cas/v1/domains/{domain}/recipes/sha256/{id[..2]}/{id}.json`, `load` requires range reads, size 1..=64MiB, full read+validate+identity check; `publish` requires atomic create+range reads, verifies via CAS, writes if absent, reloads equality check.
- **Transfer (`transfer.rs`)**: `Intent` schema `rbq.transfer-intent.v1` (deny unknown). `id()` validates schema, checks `ChunkRef` forms for domain/recipe_id and for session/destination+representation_sha256 context, size bound, preimage `"rbq.transfer-intent.v1\0"+session+destination+domain+recipe_id+representation_sha256+size_be`. `PrefixCheckpoint` schema `rbq.transfer-prefix.v1`, `id()` validates and hashes preimage `"rbq.transfer-prefix.v1\0"+intent_id+prefix_chunks_be+prefix_bytes_be+prefix_sha256+complete_byte` (uses dummy domain `0..32` for some `ChunkRef` validations as coded). `Transfer::new` binds to (destination,domain) and matches recipe fields to intent. `receive` checks cas domain, finds recipe chunk by index, validates size+bytes SHA-256, publishes via `Cas::put`, enforces published ref==expected. `checkpoint` recomputes contiguous prefix, enforces complete-case equality to intent.
- **Evacuation (`evacuation.rs`)**: types/enums (Mode/Class/Recoverability/Fidelity/Utility/Protection, Request/Unit/Transport/Verified/Partial/Plan/Step/Deferred), limits `MAX_REQUEST_BYTES=2MiB, MAX_UNITS=512, MAX_DEPS=32, MAX_SAFE=9_007_199_254_740_991`; cost computation bounds checked (details in file).
- **Backup (`backup.rs`)**: `EngineKind{RusticNative,ResticCli}`. `validate_snapshot_prefix` 8..=64 hex; `validate_snapshot_id` exactly 64 hex. `SnapshotObservation` schema `rbq.backup-observation.v1`, stage `snapshot_readable`. `BackupEngine` trait: `kind, backup(source,tag)->full id, observe_snapshot, restore_into_empty` (empty dir required). `backup_observed` enforces id/kind/stage consistency.
- **Recovery (`recovery.rs`)**: `Inventory` schema `rbq.recovery-inventory.v1`, `MAX_ENTRIES=100_000, MAX_PATH_BYTES=4096`, captures via `walkdir` (no follow links, min depth 1), path rules (relative, no backslash/control, safe segments), file SHA-256 streaming 1 MiB blocks; `digest()` canonical preimage over sorted entries. `RecoveryComparison` schema `rbq.recovery-comparison.v1`, compares expected/restored inventories (+ repo/snapshot validation) producing missing/extra/changed/matched.
- **Receipts (`receipt.rs`)**: `ReceiptBody` schema `rbq.substrate-receipt.v1`, canonical `id()` via SHA-256 preimage with chain/domain-bound validations (`ChunkRef` checks), sequence/observed_ms bounded (`<=9_007_199_254_740_991`), genesis rules. `SignedReceipt` signs/verifies with ed25519-dalek (strict); signer is hex SHA-256 of raw verifying key bytes. `ReceiptLog` stores per-chain sequence JSON under `cas/v1/domains/{domain}/receipts/{chain}/sequence/{seq:020}.json`, enforces successor rules.
- **Credentials (`credentials.rs`/`files.rs`)**: `Secret` redacted/non-Clone/non-Serialize; `Descriptor.permits` fail-closed (exact audience, not disabled, `created_at<=now<expires_at`, scopes include). `CredentialStore` trait requires authoritative lookup by id in `use_secret`, no-clobber create, durable disable before success. File store: owner-only files, sealed entries bound by AAD to id (per comments in read), upgrades plaintext on use when sealer present else refuses sealed.
- **Repo registry (`repo_registry.rs`)**: `MODEL_RESULT_SCHEMA="frog.model-result.v1"`, `MODEL_REPOSITORY_LIMIT=200`. `Endpoint{Configured,Url,Unix}`; `Source{Frog,FrogApi,Dir}` with `is_registry()`. Parse/display rules; rejects `s3|peer|node|sink`. `discover` merges sources, reports partial failures, sorts results.
- **Peer config (`peer_config.rs`)**: limits on name/connection/token-file/description; `PeerConnection{Http{base,pin},Paired{name}}`, redacted output hides tokens. `parse_connection` rejects tokens in string, `@`, enforces forms (`paired:...`, `rbq+https/http(s)://...` host:port rules). Name rules alnum/`-_.`, start/end alnum.
- **RBQ contract/wire (`rbq_contract.rs`, `wire.rs`)**: repo contract schema `ragbaz.rbq-repository.v1`, endpoint prefix, header name, object/list limits, token/endpoint validators; wire helpers for bounded reads, sha256 hex, base64, owner-only checks, secret file read (<=4KiB), percent-encode.

### Inferences
- Core is “validated models + deterministic algorithms”: safety relies on strict parsing, schema tags, deny-unknown fields, and content/digest binding. “Not proven” is explicitly called out in many docs/comments (durability, retention, authority beyond local checks, etc.).

### Gaps
- `migration.rs`, `unit.rs`, `gift.rs` not exhaustively summarized line-by-line here (present in tree/exports); survey emphasizes the prompt’s key abstractions.

## 2) Native-only implementations (`rbq-native`): I/O vs rules

### Takeaway
`rbq-native` re-exports core and implements all I/O: filesystem object store, subprocesses, networking/serving/transports, OS/keyring integration, layer orchestration (export/validate/publish/restore flows), discovery/peer/repo sync, restic/serve glue. Rules that are portable remain in core; native enforces host policies (symlink refusal, permissions, timeouts, feature gating).

Key files:
- `crates/rbq-native/Cargo.toml` (features: https, storage-object-store, peer-http/transport/quic, serve, term, secret-service, unit-core; deps include object_store, ureq, quinn/rustls, tiny_http/rcgen/mdns-sd, tungstenite, keyring/chacha20poly1305 on linux, etc.).
- `crates/rbq-native/src/lib.rs` (re-exports core, module list + feature gates).
- `crates/rbq-native/src/storage.rs` (`FsObjectStorage` via object_store local fs + tokio current-thread runtime): hard-link probe for atomic create-if-absent capability, owner-only perms tracking on unix, `open`/`open_read_only`, `put_if_absent_file` staging+hardlink/rename fallback, guards against symlink components, maps errors.
- `crates/rbq-native/src/layer.rs` (layer snapshot model: schemas `rbq.layer.snapshot.v1`, known/external layers list, chunk/manifest key layout, validation rules, publish/load/assemble/stats; uses core storage trait).
- Layer owners: `gitlayer.rs`, `mneme.rs`, `frog.rs`, `agenda.rs` (export/validate/publish/restore orchestration + subprocess/validators).
- Discovery/inventory: `repos.rs`, `inventory.rs` (git discovery/inspection via `process`, walkdir rules).
- Peers/transports/serve: `peer.rs`, `peer/*`, `transport.rs`, `transport/*`, `repository.rs`, `repository_sync.rs`, `serve.rs`, `restic_rest.rs`, `dash_pairing.rs`, `private_http.rs` (feature-gated).
- Misc: `drive.rs` (enrolled drives/markers), `process.rs` (subprocess runner), `config.rs`, `journal.rs`, `sync.rs`, `status.rs`, `wire.rs` re-exports usage, `credentials/*` native integrations.

### Cited Findings
- `FsObjectStorage` (storage-object-store): blocks on internal tokio runtime for object_store ops; `capabilities().atomic_create_if_absent` depends on hard-link probe (`probe_hard_links`); on unix sets/records owner-only perms intent; `open_read_only` does not probe hard links (writes not atomic-claimed). `put_if_absent` uses `PutMode::Create` when hard links available else check-then-rename (single-writer caveat). `list_prefix` lists then filters by raw prefix string, sorts, truncates. Refuses symlink components in any path segment (including leaf) via `ensure_no_symlink_components`.
- Layer format/layout (native): chunks at `{layer}/v1/chunks/sha256/{aa}/{sha256}`; manifests at `{layer}/v1/snapshots/{label}/{name}.json`. `put_chunk` verifies existing bytes on head hit/mismatch cases; `publish_files` chunks+digests then writes manifest with `put_if_absent` (no overwrite). `assemble` refuses overwrite, verifies each chunk and whole-file SHA-256, sets perms (0600 on unix).
- Peer/transport surfaces (from lib.rs/modules): `rbq-peer/0` (HTTP, peer-http), `rbq-peer/1` over TCP/UDS/QUIC/datagram behaviors in `transport/*` (bounded assemblies, limits described in module docs), `serve` (local HTTPS status page, announcements), restic REST server support (`restic_rest.rs`, feature serve).
- Subprocess/host rules: `process.rs` used by git/frog/mneme/validators; timeouts/env scrubbing patterns appear in callers (e.g. `repos.rs`, `frog.rs`).

### Inferences
- Native is the only place for OS/network/process/keyring concerns; core remains portable and testable with `MemoryObjectStorage`/fixtures.

## 3) On-disk / wire formats

### Takeaway
Formats are explicit: JSON for most structured data (serde, many `deny_unknown_fields`), TOML/YAML for config (native loader), content-addressed object keys with fixed namespaces, schema/version strings embedded in JSON (`rbq.*.v1` etc.), length-prefixed framed stream protocol (`rbq-stream-wire`), RBQ repo wire contract (`rbq-repository.v1.json`) and peer protocols (`rbq-peer/0`, `rbq-peer/1`).

### Cited Findings
- Config: TOML/YAML per README precedence/layers; unknown keys/competing formats at same layer errors; `rbq_home` not redirectable by home-local file.
- Object keys/layouts: see §1 (CAS/pack/index/recipe/receipts keys; layer chunk/manifest paths; repo contract prefix `/api/rbq/`).
- Schemas/examples in `contracts/`: `cas-chunk.v1.schema.json`, `raw-pack.v1.schema.json`, `raw-placement.v1.schema.json`, `blob-recipe.v1.*`, `stream-read/report v1`, `transfer-*`, `receipt-checkpoint.v1`, `substrate-receipt.v1`, `evacuation-*`, `recovery-*`, `rbq-repository.v1.json`, `rbq-preservation-status.v1.json`, `preservation-observation.v1.json`, etc.
- Stream wire (`rbq-stream-wire`): frame `[kind:1][len:u32 be][payload]`; kinds 1=request JSON,2=begin JSON,3=data,4=final report JSON,5=failure. `Request` schema `rbq.stream-read.v1` (grant 32 hex, offset/length bounds), `Report` schema `rbq.stream-report.v1`. `FramePolicy` bounds (metadata/data/range). WIT/IDL: `contracts/idl/stream.json`, generated `contracts/generated/wit/stream.wit`, `stream.schema.json`, TS/Gleam/openapi artifacts.
- Receipts: signed JSON `{body, signer(hex SHA256 of raw ed25519 pubkey), signature(hex)}` with canonical preimage hashing (`receipt.rs`).
- Peer APIs: `rbq_contract` defines token formats (`rbm_`/`rbs_` + 64 hex), endpoint UUID form, limits; peer modules define `rbq-peer/0` (HTTP) and `rbq-peer/1` (TCP/UDS/QUIC/datagram) behaviors (paging/object limits noted).

## 4) Streaming

### Takeaway
`rbq-stream-wire` is the bounded framed range-read stream with verification (serve + verifier). Native peers use paging and capped object transfers (`rbq-peer/0` page 5000, max object 64 MiB in code excerpts; `rbq-peer/1` has assembly/budget limits). `serve` is an HTTP status page (not SSE observed); `term` is a websocket terminal (feature). Subprocess IO is handled by `process` (not a custom stream protocol). Backpressure/boundedness is explicit via frame policies, request/range validation, and transport caps.

### Cited Findings
- `rbq-stream-wire/src/lib.rs`: `BLOCK=64KiB, MAX_RANGE=16MiB, MAX_HEADER=4KiB`, `FramePolicy`, `Request/Report` validation, `serve_one_with_policy` streams blocks computing SHA-256 and emits report/failure, `Verifier` incremental verification (semantic API). CLI `stream_cli.rs` runs trusted local worker, timeouts, writes only after verified persist.
- `rbq-native/src/peer.rs`: `rbq-peer/0`, `PAGE=5000`, `MAX_OBJECT=64MiB`, retry/timeout logic; `PeerApi` trait operations (status/list/get/put/hash). `repository_sync.rs` enforces chunk-before-manifest additive sync behavior (per module docs seen earlier).
- `rbq-native/src/transport.rs`/`transport/*`: `rbq-peer/1` over TCP/Unix/QUIC/datagram with chunked datagram reassembly and bounds (per module doc excerpts in lib/read). `serve.rs`: local HTTPS status page + announcements (no SSE seen). `term.rs`: websocket terminal session.
- `process.rs`: subprocess execution helpers (timeouts/capture patterns used by layers).

## 5) Sorting / indexing / searching

### Takeaway
Deterministic ordering is used throughout: `ObjectKey` Ord, `list_prefix` returns sorted keys, BTreeMap/BTreeSet for dedup/order (pack seen set, recovery inventory map, peer catalog, repo registry merge/sort), sorted content digests (layer files list sorted by `path\0sha256`). Discovery uses `walkdir` with depth/exclude rules. Indexing is content-addressed keys + manifests (layer manifests list files/chunks; pack indices list chunks). No full-text/inverted index engine found in scanned core/native code; “search” is prefix/list/filter and owner-tool delegated search (e.g. Mneme SQLite owned externally).

### Cited Findings
- `storage.rs`: sorted listing by key. `pack.rs`: `BTreeSet` for dedup of chunk sha256s. `recovery.rs`: `BTreeMap` inventory, digest computed by sorted iteration. `repo_registry.rs`: sorts checkouts and merges with ordered rules. `peer_config.rs`: `BTreeMap` catalog. `layer.rs`: `content_digest` sorts `path\0sha256\n`. Layer/packs/manifests act as structural indexes.
- Discovery: `walkdir` in `recovery.rs`, `repos.rs`, `inventory.rs` (no follow links, depth/exclude constraints, symlink/special handling per module rules).
- No Tantivy/FTS/inverted index implementation observed in `rebsync-core`/`rbq-native` sources scanned.

## 6) WIT/component or arch-none work, and portability rules implied

### Takeaway
Explicit WIT/component work exists: proposed substrate WIT (`contracts/proposed/wit/substrate.wit`, review-stage host interfaces for values/content-read/write/evidence/transfer), generated stream WIT/world (`contracts/generated/wit/stream.wit`, `ragbaz:preservation@0.1.0` stream-verification verifier world), and arch-none pilot (`evaluations/arch-none/README.md`) building `rebsync-core` as `wasm32-unknown-unknown` component importing only `ragbaz:host` (pinned) with wasmtime null-host refusal and JS host via `jco` mapping; custom getrandom routes to `ragbaz:host/entropy` (no fallback). Portability rules: core wasm targets checked in CI (per README), core has no I/O/native-only deps, native re-exports core, WIT surfaces are contracts/pilots (some marked review-stage/not implemented service replacements).

### Cited Findings
- `contracts/proposed/wit/substrate.wit`: package `ragbaz:substrate@0.1.0`, interfaces `values, content-read, content-write, evidence, transfer` (review-stage, not implemented service/legacy wire replacement).
- `contracts/generated/wit/stream.wit`: `ragbaz:preservation@0.1.0` interface `stream-verification` (range-request/report, verifier resource, start) + world `verifier-component` exporting it; plus `contracts/idl/stream.json` and generated TS/Gleam/schema/openapi.
- `evaluations/arch-none/README.md`: core as wasm32-unknown-unknown component importing only `ragbaz:host`; wasmtime+`wac plug` null host => unavailable; `jco transpile` with host mapping => CAS roundtrip/entropy work. `HostStore` adapts host object store to `ObjectStorage`; getrandom custom uses `ragbaz:host/entropy` only. Pinned `wit/deps/ragbaz-host/host.wit`, `vendor/ragbaz-host/host.mjs`, `VENDOR.lock.json`, `run.sh` drift guard.
- `README.md`: `rebsync-core` runs on wasm32-wasip2, wasm32-unknown-unknown (edge/browser), native; CI checks core on both wasm targets. `crates/rebsync-core/Cargo.toml`: wasm32-unknown-unknown getrandom custom dependency note; optional `unit-core`.

## 7) Cross-cutting notes (for future portable data-model design)
- Strong invariants already present: strict key/hex/schema validation, deny-unknown serde, content addressing, verify-on-read/write, explicit capability flags (`atomic_create_if_absent`, `range_reads`, etc.), clear core/native split.
- Main persisted substrates: object-store CAS + raw packs + blob recipes (+ RecipeStore) + placements; layer snapshots (manifests + content-addressed chunks) for Mneme/Frog/Agenda/Git/Hypomnema/Binaries/opendata-external; signed receipt chains; recovery inventories/comparisons; RBQ repo wire contract + peer protocols; stream framing for range reads.
- M1 recovery (`docs/M1-ENCRYPTED-S3-RECOVERY.md`, `scripts/rbq-s3-recovery.py`) backs up the whole object root via restic (encrypted) as an operational recovery path, distinct from native S3 ObjectStorage adapter and from per-repo Git snapshot semantics.
- Gaps/risks to carry forward: no full-text search/index beyond structural/listing; proposed substrate WIT not implemented as runtime service; `rbq-peer/1` frame details not exhaustively parsed in this pass (noted).