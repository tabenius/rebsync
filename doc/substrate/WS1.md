# WS1 — local Pieces repository

Implemented in `rbq-piece-store`; no network clients, background processes or
credentials. `Repository` exposes synchronous describe/list/read/append routes.
`LocalRepository` implements them on a private host directory. `PieceStore`
selects an authorized CAS domain and adds draft, attachment, inline reference,
sealed-template, pinned read, history and prefix-list operations.

## Identity and layout

The existing `rebsync_core::piece_store::{publish_after,read,rebuild}` performs
revision publication, verification and parent/candidate reconstruction. Core CAS
and `rbq.blob-recipe.v1` handle bodies above 256 KiB with 256 KiB chunks. Bodies
above 64 MiB are rejected before writes. No hashing/chunking format is forked.
Two children remain two heads. `history` returns core `History` (all revision pins,
all candidate heads, and completeness); revision vector order is digest order,
not chronology. Missing parent pins make `complete` false. Reads require a chosen
pin. Neither timestamps nor listing order select a revision.

Logical repository keys:

| Content | Key |
| --- | --- |
| Core chunks, bindings, recipes | Existing `cas/v1/domains/<domain>/chunks/sha256/<prefix>/<digest>` |
| Retained binding inventory | `pieces/v1/<domain>/<piece\|draft\|att>/<id>/<binding-digest>` |
| Immutable inline reference | `inline/v1/<domain>/<source-binding-digest>/<record-digest>` |
| Filled sealed template | Existing `mallar/v1/pieces/<exact-byte-sha256>.json` |

Inventory objects contain an existing `ChunkRef`, serialized as canonical JSON.
They are published last. Interrupted publishers may leave retained CAS objects;
no garbage collection removes them. All keys above are replicated, including
inventory objects. A digest or domain is not an authorization grant.

Attachments expose `att:<hex>` names and reuse core node bindings by reserving
`change-set:attachment-<hex>` internally. The existing core node vocabulary has
no attachment variant; this mapping avoids changing its contract. The hex suffix
is limited to 117 characters to fit core's 128-character name bound. Confirm this
reserved namespace before adding external change-set import.

Inline links are immutable content records, not mutable collaboration events.
They refer to binding digests (which retain the payload/recipe references) and
are scoped to one source revision and domain. `check_inline_refs` reports missing
target bindings or payloads as `dangling`; corrupt targets and unavailable storage
remain errors. It does not interpret body markup or grant the target's audience.
New revisions need explicit links. New schemas and synthetic, independently
encoded vectors live in `contracts/proposed/rbq-{inline-ref,local-object}.v1.*`.
Their JSON digest convention follows nostoi-v1; records have no embedded digest,
so the append object's digest covers the entire canonical record.

Template instances use `sealed_template::observe` and `observe_object`, including
the upstream validator vectors and the original size limit. Exact envelope bytes
are retained without CBOR or compression. Retrieve them with `Repository::read`
using the returned observation key. Supersession remains in the governed edge
ledger; this crate does not invent a template revision identifier or parent.

## Physical representation

Each file is `<root>/<repository-uuid>/<sha256(logical-key)>.rbqo`: a
`rbq.local-object.v1` JSON header, LF, and represented payload. Metadata records
logical key, original SHA-256, original size, UTC creation time, `representation`
(`bytes|cbor`) and `encoding` (`identity|zstd`). These files are a local storage
format, never the bytes sent to the existing repository append route.

Core bindings/recipes, drafts and binary attachments retain exact logical bytes.
New canonical inline records use deterministic CBOR. CBOR sorts encoded text
keys bytewise, restricts integers to 64 bits, and rejects floats, tags, byte
strings, duplicate keys, indefinite lengths, non-minimal encoding and trailing
bytes through exact round-trip validation. Digest fields remain text; the optional
schema-specific 32-byte digest optimization is not implemented. Canonical JSON
uses ASCII escaping, including UTF-16 surrogate pairs, matching nostoi-v1.

Zstd level 3 compresses each object separately, only at 256 bytes or above and
only if it saves at least 5%. Incompressible/already-compressed media stays
identity encoded. No compression context spans objects. Sealed templates bypass
compression entirely. The host must classify other secret-bearing content before
calling this plain-content API: it cannot recognize arbitrary personal secrets.

Decode is bounded to 256 KiB plus one overflow-detection byte, with an 8 MiB zstd
window ceiling. Full logical size and SHA-256 are checked before returning bytes.
The window ceiling admits the default streaming encoder's frame window while
bounding decoder memory; a too-small 1 MiB ceiling was caught and fixed by tests.
Large content is reconstructed by core up to 64 MiB, never accepted as one wire
object. Publication uses a private temporary file, file fsync, atomic no-clobber
publication and directory fsync. There is no overwrite/delete escape hatch.
Durability still depends on filesystem behavior; no cross-object transaction,
backup guarantee or interrupted-publication garbage collection is claimed.

## Route and sibling integration

```rust,ignore
let repo = LocalRepository::open(root, repository_uuid, observe_only)?;
let pieces = PieceStore::new(&repo, authorized_domain)?;
let pin = pieces.put_draft("draft:ab", supplied_body, selected_parent)?;
let bytes = pieces.get("draft:ab", &pin)?;
```

WS2 should implement `rbq_piece_store::Repository` for cloud access and transfer
logical bytes, never `.rbqo` files. List uses raw prefix, exclusive `after`, and
limits 1–100. The HTTP host supplies the default limit 20. Append verifies the
supplied `x-content-sha256`, returns `created=true` for a new object (201), false
for an identical retry (200), and `Conflict` for different bytes (409). Oversize
maps to 413; actual missing objects map to 404. Other errors must not become an
empty listing. Repository description uses `local:<uuid>` internally; the HTTP
host substitutes its actual authorized `/api/rbq/<uuid>` endpoint.

`append_cbor` and `read_cbor` support canonical JSON records only; the latter
refuses legacy/noncanonical JSON to avoid changing identity. WS2/WS3 negotiate
`Accept: application/cbor` and Content-Encoding at their HTTP boundary. The
`representation` module provides bounded `identity|zstd|gzip` encode/decode helpers;
JSON/identity remains the default. Decompress before CBOR decoding, verify the
canonical JSON digest, and never apply compression to a mixed secret/attacker
context. No HTTP server, negotiation parser or CBOR-sequence stream is included.

WS3 opens an observe-only handle for contained instances; describe omits append
and all writes are refused. Authorization must stay above this local OS-user
boundary. `Error::Unreachable` distinguishes unavailable storage from absence;
`last_good_at()` reports the last successful operation for this handle, or None
until one succeeds. The host persists/report this health timestamp if required
across restarts. Errors are fixed strings with no caller bytes. Authentication
is absent from this crate. Inputs containing literal `rbm_`/`rbs_` prefixes are
rejected before publication, including credentials crossing chunk boundaries.

WS4 can append its frozen chain entries through `Repository`; WS1 introduces no
replacement chain type. WS5/WS6 can use explicit binding pins and inline checks.
Chain verification, event packing/segments and causal ordering remain WS4/WS2
integration work. This crate does not batch revision objects into packs.

## Measured sizes

Reproduce with
`cargo test -p rbq-piece-store measured_synthetic_payload_sizes -- --nocapture`.
All fixtures are labelled synthetic; no production defaults insert content.
Numbers are bytes, excluding local header/filesystem overhead, measured with the
locked zstd version at level 3. CBOR columns for existing formats compare possible
representations; they do not mean those formats are reserialized at rest.

| Synthetic payload | JSON | CBOR | CBOR + zstd | JSON + zstd |
| --- | ---: | ---: | ---: | ---: |
| Draft with 80 repeated prose lines | 5,644 | 5,558 | 103 | 107 |
| Recipe for a 512 KiB binary attachment | 469 | 426 | 250 | 256 |
| Inline reference | 335 | 302 | 200 | 201 |

The 524,288-byte synthetic incompressible binary is 524,309 bytes with zstd as a
single measurement input. Storage uses two uncompressed 262,144-byte chunks;
there is no CBOR/JSON representation of arbitrary binary under the restricted
logical-record model. Repeated prose deliberately demonstrates compressibility,
not an expected average production ratio.

## Validation and remaining scope

`cargo test -p rbq-piece-store`: 12 integration tests pass. Coverage includes
reopen/offline reads, >256 KiB recipe reconstruction, 64 MiB refusal, two retained
replica candidates, idempotent and order-independent union copies, missing parent,
dangling target and payload, redacted credential refusal with no files written,
observe-only, concurrent immutable conflict, pagination, unavailable repository
with retained last-good timestamp, decompression bounds, canonical CBOR refusals,
gzip fallback, existing sealed-template vectors and proposed contract vectors.
No test starts a server or uses a network connection.
`cargo build -p rbq-piece-store` and
`cargo clippy -p rbq-piece-store --all-targets -- -D warnings` also pass.

Not implemented: HTTP/auth service, outbound sync scheduler, event-log/pack engine,
ACL decisions, extraction of refs from markup, subscriptions, garbage collection,
empty draft/attachment payloads (core `ChunkRef` requires size >=1), or a persistent
health index. Listing scans and verifies files and is not optimized for large
inventories. Paginated listings are not transactional snapshots under concurrent
writes. Applications must not treat one observed candidate as a globally settled
winner. Attachment namespace reservation and empty-body representation need an
explicit integration decision; this change does not alter existing contracts.
