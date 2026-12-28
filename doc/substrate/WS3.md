# WS3 — offline pub/sub over RebSync

`rbq-pubsub` provides per-piece/room immutable streams without a broker, network
client, credentials, background thread, or cloud dependency. `publish` appends
immediately; `publish_batch` stores a caller-supplied batch as one segment.
`subscribe(topic, Option<Cursor>)` returns a blocking local stream with
`next_timeout` and serializable `cursor`. `heads` includes known incomplete tips;
`missing_parents` reports missing digest references. Empty inventories stay empty.
Use `Journal` for transactional SQLite segments and durable consumer cursors.
`MemoryRepository` is ephemeral.

## Identity, storage, and compression

The publisher uses `rbq_chain::Entry` and its shared verifier. Every entry
uses exactly the frozen fields. Nostoi-v1 canonicalization matches Python stdlib
`json.dumps(sort_keys=True,separators=(',',':'))`, including ASCII escaping,
surrogate pairs, full u64 / i64, and rejection of floats. The existing core gift
serializer uses a different canonicalization profile and cannot substitute.
No CAS, blob-recipe, or binding implementation is copied. Keys use core
`ObjectKey::parse`; large event bodies must use existing core CAS references.

Topics accept `piece:<1–128 lowercase hex>/<channel>` or `room:...`, where channel
is 1–64 ASCII alphanumeric, underscore or hyphen in the publisher.
Single and batch publications use `segments/<escaped-topic>/<segment-digest>`.
The supervisor stores individual entries at `chain/<escaped-topic>/<entry-digest>`.
Both call `rbq_chain::topic_key` to encode underscore, colon and slash as
`_5f`, `_3a` and `_2f`. Decode and verify a segment before projecting individual
entries. There is no implicit mirror between the journal and supervisor.

Colon is illegal in the existing repository wire contract. The proposed segment
schema and synthetic cross-language vectors live under `contracts/proposed/`.
The stored object is a core-deterministic CBOR envelope. `data` is a CBOR byte
string (an integer-array projection in the JSON schema). It contains a deterministic
CBOR array of same-topic entries, optionally compressed. Entry digest fields stay
hex strings; no digest byte-string transcode is necessary. Map keys follow lexical
encoded-key ordering, shortest integers/lengths are used, and decoding must
re-encode byte-identically. Floats, tags, duplicates, indefinite encodings, unknown
fields and trailing CBOR bytes fail verification.

`digest` identifies the logical segment: SHA-256 of nostoi canonical JSON of
`{"schema":"rbq.pubsub-segment.v1","entries":[...]}`. `sha256` and `size` separately
verify the **uncompressed CBOR payload**, independent of `encoding`. Each entry's
canonical JSON digest is also verified. Payloads >=256 bytes use zstd level 3
only when smaller; smaller payloads remain identity. Decoding also accepts gzip.
`ingest_json` accepts JSON+identity entries. Ingestion normalizes the stored encoding
and skips already-known entry sets, so alternate encodings do not cause duplicate
delivery. No uncompressed payload may exceed 64 MiB; decompression reads at most
declared size + 1 and rejects mismatch. Envelopes must fit the existing 256 KiB
repository object limit. Oversized batches fail explicitly; callers split them or
use CAS references. There is no automatic chunking, repacking, or deletion.

The repository object is the envelope itself. Existing `x-content-sha256` semantics
remain SHA-256 of those uncompressed HTTP object bytes; the envelope's inner
`sha256` is a distinct payload checksum. HTTP Content-Encoding, Accept negotiation,
and CBOR-seq framing belong to WS2's transport adapter, not this crate.

## Causality, reconciliation, and cursors

Publish derives parents from all local heads, sequence from the author's previous
entries, and lamport from parent clocks. Atomic conditional append retries if any
repository writer changed the snapshot; separate handles sharing one replica ID
therefore cannot allocate duplicate sequence slots. A replica ID must not be used
by independent offline stores. Forked `(topic, author, seq)` slots are explicit
errors, never resolved by time or list order.

Union verifies entry and segment identities, parent clocks, exact lamport steps,
and the author's causal sequence. Missing-parent entries and all descendants are
held without delivery; publish into an incomplete topic is refused. Repeating
or reversing valid segment ingestion produces the same event set and replay.
Timestamps are UTC information only. Ready entries are chosen by `(lamport,digest)`.

A cursor stores topic plus the delivered digest set, not a positional offset:
late-arriving concurrent entries cannot be skipped after resume. Cursor history
must exist locally and be parent-closed. Every entry is delivered once per cursor
lineage. Save the cursor **after** application processing; transactional side effects
and acknowledgement durability belong to the consumer.

Deterministic presentation applies to a replay of a fixed merged set. An online
tail cannot retroactively insert an unseen concurrent entry before an already
delivered entry without violating exactly-once delivery. It guarantees causal
order, orders currently available ties deterministically, and emits newly learned
concurrent entries later. No finite offline-capable stream can promise a globally
final total ordering before it knows all future replicas' entries.

## Integration and limits

WS1/WS2 implement `Repository` with atomic complete `list` snapshots, immutable
`read`, conditional atomic `append(version,batch)`, and `wait(version,timeout)`.
Version changes and wakeups must cover **replication as well as local appends**.
The adapter may implement a checked polling wait; it must never lose a change
between list and wait. Failed reads/listings are errors, never empty lists.
`last_good_at()` records the last successfully verified local inventory; unavailable
errors include that timestamp (or `never`) and suppress potentially secret adapter
error text. Cloud availability is a separate WS2 observation and cannot prevent
these local operations. The existing remote append route alone cannot provide
local author transaction serialization; WS1 must provide the transaction boundary.

WS4 replaces the marked struct plus canonicalization/graph validation with its
shared chain crate after merge. WS5/WS6 publish their event bodies here; mutable
register/revocation interpretation is outside WS3. Author ID is not authentication.
The host must authorize the repository and topic, classify public/non-secret
bodies before compression, and keep sealed templates on their dedicated path.
Token-like `rbm_`/`rbs_` material is rejected anywhere in an entry; entry and segment
Debug redact contents. This guard does not classify arbitrary application secrets.
Observe-only handles reject publish and ingest; subscription/heads remain available.
Replication for an observe-only consumer uses a separately authorized store adapter.

Deliberately absent: durable WS1 adapter, networking/relay process, async runtime
adapter, automatic batch timer, retention/compaction, ACL/register policy, and
sealed-template handling. Inventory verification currently scans the topic per
poll and graph selection can be quadratic; cursor size grows with delivered history.
The host needs inventory quotas; this is a correctness-first local substrate, not
an unbounded high-volume service. Channel grammar, escaping, transaction API and
cursor compaction should be agreed during integration.

## Measured synthetic payloads and verification

`cargo test -p rbq-pubsub payload_measurements -- --nocapture` uses 32 synthetic
review comments, fixed UTC timestamp, linked parents and real computed digests.
Sizes below exclude the envelope and repository keys. Single-entry measurements
include the one-element segment array (2 JSON bytes / 1 CBOR byte of framing).

| Payload | JSON bytes | CBOR bytes | CBOR+zstd bytes |
| --- | ---: | ---: | ---: |
| One entry (one-element array) | 401 | 356 | 278 |
| 32-entry segment | 14,915 | 13,434 | 1,736 |

Compression is measured, not estimated. The segment is 88.4% smaller than its
JSON representation. The JSON/CBOR numbers are independent of compression library
version; zstd byte counts may change with a different library version.

Tests cover offline publish/merge, commutative and idempotent union, held ancestors,
cursor resume, deterministic concurrent replay, local/replication wakeups, 32
concurrent same-author writes across handles, canonical Python vectors, malformed
CBOR, clocks/sequences, token redaction, observe-only refusal, unreachable stores,
gzip/JSON interop and decompression bounds. No test uses the network.

Final verification on 2026-12-26: `cargo build -p rbq-pubsub --locked` passed;
`cargo test -p rbq-pubsub --locked` passed (14 unit tests, 0 failures; 0 doctests);
`cargo clippy -p rbq-pubsub --locked --all-targets -- -D warnings` passed;
`cargo fmt -p rbq-pubsub -- --check` passed. Additional regressions cover a late
concurrent branch after cursor resume and direct repository replication waking
an observe-only subscriber without calling `PubSub::ingest`.
