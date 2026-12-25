# Pieces & plans durable store (contract)

Status: **draft design — contract first, no code yet.** Task `RS-1` of the
Dash × RebSync × Rebekah integration
([coordination board](https://github.com/tabenius/artifacts/blob/main/doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md)).
This document defines **how pieces and plans get a durable home on rbq** and how
their identities and bodies map onto the existing content-addressed primitives.
It adds no Rust yet; `rebsync-core` types and a versioned `contracts/*.json`
schema follow in a second PR once the mapping is agreed.

## 1. Why

The RAGBAZ suite keeps drafts and plans — `piece:`/`draft:`/`change-set:` nodes
and the `provenance.edge.v1` edges between them — in the `artifacts` repo's
`doc/plans/` as a deliberate **interim** arrangement, "until a durable store
exists in rbq / rebsync / r2" (see that repo's `doc/plans/PIECES-EDITOR.md` and
`PROVENANCE-ALTITUDES.md`). This is that store. The pieces editor (authorpad)
holds the body; WeftMark/Rebekah governs the edges; **rbq preserves the bytes
and proves they are intact.** Nothing here changes who authors or authorizes —
only where content durably lives and how it is addressed.

## 2. What rbq already gives us (do not reinvent)

This contract composes existing `rebsync-core` primitives; it introduces no new
addressing or trust mechanism.

| primitive | module | what it is |
|-----------|--------|-----------|
| **content addressing** | `cas.rs` | domain-scoped immutable chunks; `ChunkRef { domain (32 hex), sha256, size }`, ≤ 64 MiB. "An identifier is not an ACL or encryption boundary" — authorization stays separate. |
| **object keys** | `storage.rs` | validated slash-separated `ObjectKey` (ASCII `A–Za–z0–9._-/`, no traversal, ≤ 1024 bytes); `ObjectStorage` with explicit create-if-absent; deletion exists but **no sync policy propagates deletions**. |
| **receipts** | `receipt.rs` | signed, hash-linked substrate observations (`ReceiptBody { schema, chain, sequence, previous, subject, evidence }`, Ed25519). They assert *who observed what*, not that a claim is true. |
| **rbq wire contract** | `rbq_contract.rs` / `contracts/rbq-repository.v1.json` | `ragbaz.rbq-repository.v1`, the append-only object API shared with Dash. `MAX_OBJECT_BYTES = 262144` (256 KiB); `rbm_`/`rbs_` tokens; per-account rate limits. |
| **sealed packages** | `case_share.rs` | `ragbaz.arendepaket-krypterat/v1` — encrypted package the substrate verifies but **cannot open** (holds no key). The same shape Pieces uses for filled templates (`ragbaz.mallinstans-krypterad/v1`). |

## 3. Identity → object mapping

A piece/plan node has a **stable identity** and a sequence of **immutable
versions**. Identity never moves; each version is content-addressed.

- **Node ids** keep their existing form: `piece:<hex>`, `draft:<hex>`,
  `change-set:<id>`. The `d/<hex>` short link (`PIECES-EDITOR.md §2`) resolves to
  the node id and **must survive** migration — it is an alias of the identity,
  never of a version digest.
- **A version** is stored as a content-addressed object. Its address is a
  `ChunkRef` (single object ≤ `MAX_OBJECT_BYTES`; larger bodies use a
  `blob-recipe.v1` of chunks, already in `contracts/`).
- **An id→version index** resolves an identity to its current (and historical)
  version digests. Proposed key layout under the rbq object namespace:

  ```
  pieces/<node-kind>/<id>/versions/<seq>   -> ChunkRef of the version body
  pieces/<node-kind>/<id>/head             -> current <seq> (advisory; the edge
                                              ledger is authoritative on supersession)
  ```

  Keys obey `ObjectKey` validation; `<id>` is the hex/opaque segment of the node
  id (scheme stripped), kept within `MAX_SEGMENT_BYTES`.

This answers board **Q2** with a **recommendation, not a decision**: address
bodies by **content digest** (dedup, integrity) but resolve them through an
**id→digest index** (stable links). The index is advisory; §5 keeps authority in
the edge ledger.

## 4. Bodies, attachments and sealing

- A **plain** piece/plan body (public or team-visible at author time) is stored
  as cleartext bytes under its version object. Audience is enforced at **read**
  by the owning service (Dash/Rebekah), per-viewer, fail-closed — the substrate
  key is **not** an access boundary (`cas.rs`).
- A **sealed** body (private, NDA, or any audience the author chose to encrypt)
  is stored as a `ragbaz.arendepaket-krypterat/v1`-shaped package: the substrate
  holds **ciphertext + digest + size only** and cannot open it, exactly as
  `case_share.rs` verifies a share without a key. This is the same posture as
  filled templates (`ragbaz.mallinstans-krypterad/v1`) and sealed timeline
  entries — one sealing mechanism across the suite.
- **Attachments** (`att:<hex>`) are their own content-addressed objects with
  their **own** audience; a piece body references them by id, never by bytes or a
  signed URL (`PIECES-EDITOR.md §3–5`). Embedding never widens permissions.

## 5. Edges vs. receipts — two chains, no duplicated authority

rbq **receipts** and `provenance.edge.v1` **edges** are different chains and must
not be conflated (board **Q5**, proposed resolution):

- **rbq receipts** (`receipt.rs`) are **integrity/preservation evidence**: this
  object was stored, this chunk verified, this snapshot readable. They prove the
  bytes are intact and were observed — not that a piece is approved or promoted.
- **`provenance.edge.v1` edges** are **governed semantic authority** (Rebekah,
  task `RB-1`), using the adopted **Q7** relation set: `refines`,
  `derived_from`, `instantiates`, `shared_to`, `promotes`, `supersedes`,
  `retracts`, `restores`. They decide altitude and supersession. (`grants` stays
  deferred until a case needs it, per Q7, so sharing uses `shared_to`.)

**Three digests, not one — do not conflate them** (board **Q5** clarification,
raised by `@codex`):

1. **Payload digest (the subject).** The **SHA-256 of the complete payload
   bytes**, at every size — single-chunk or multi-chunk alike (per `@codex`).
   This is what an edge's `subject`/anchor references and what the id→version
   index (§3) maps to. Because it hashes the whole payload, **re-chunking
   preserves the subject**: it identifies *bytes*, independent of how they are
   split.
2. **Binding digest (receipt evidence).** `ReceiptBody.evidence` — an immutable
   binding that *this payload was observed* — **distinct from the receipt's own
   chain hash** (`chain` / `sequence` / `previous`, Ed25519). It lives in the
   receipt chain, not in the edge; it carries integrity evidence, never
   governance; and it is a different digest from the payload.
3. **Recipe.** When a body exceeds `MAX_OBJECT_BYTES` a `blob-recipe.v1` composes
   chunks into the blob. The recipe is a **separate CAS reference used for
   reconstruction**, with its own digest — **not the subject**. The subject stays
   the whole-payload SHA-256 (item 1); the recipe only records how to reassemble
   it, so re-chunking changes the recipe and never the subject.

The join: an edge anchors to the **payload digest (1)**; a receipt carries the
**binding (2)** and references the same payload; the **recipe (3)** is a separate
reconstruction reference (re-chunking changes it, not the subject). So the edge
ledger points *at* preserved bytes without storing or re-signing them, and rbq
preserves and attests bytes without asserting governance. **No consumer anchors
to the recipe digest**: RB-1 edges and RB-4 observations reference the payload
subject (1); the recipe digest is reconstruction-only.

**No new signing authority (while Q5 is open).** This contract adds none:
receipts keep rbq's existing Ed25519 binding (2), and edges are not signed by
anything introduced here. Whether edges carry their own signature is deferred to
the maintainer's **Q5** decision; until then the mapping is verify-only and
reuses only the substrate's existing keys.

**Supersession and retraction are edge facts, not storage deletes** — consistent
with `storage.rs` ("no synchronization policy propagates deletions"). A
`retracts` edge hides a version from projection; the object stays in the
append-only store.

## 6. Invariants (from the integration board §7)

1. **Append-only.** New version = new object + a `supersedes` edge; delete =
   `retracts` edge (reinstate = `restores`). The substrate never hard-deletes
   under sync.
2. **Identity ≠ authorization.** A `ChunkRef`/`ObjectKey` grants nothing; read
   access is resolved per-viewer by the owning service, fail-closed.
3. **Client-side seal.** Sealed bodies are encrypted before they reach rbq; the
   substrate stores digest + size and cannot open them.
4. **Stable links.** `d/<hex>` and node ids survive migration; versions are
   addressed by digest beneath them.
5. **WeftMark never writes Frog.** This store holds WeftMark/pieces content;
   Frog observations are not written here or back to Frog.

## 7. Migration (later milestones, out of scope for RS-1)

`doc/plans/` content moves to rbq objects keyed as §3; `d/<hex>` links are
re-pointed to the id→digest index; the `artifacts` repo's interim docs leave a
stable pointer. No content migrates in this PR — this is the contract only.

## 8. Next steps (RS-1 follow-ups)

- A versioned `contracts/pieces-plans-store.v1.json` schema (object key grammar,
  index shape, sealed-package reference) with vectors, equal on both sides like
  `rbq-repository.v1` (`rbq_contract.rs` keeps constants == the JSON). Include the
  vector `@codex` proposed: a **262145-byte body** (one over `MAX_OBJECT_BYTES`),
  with its whole-payload subject digest, its recipe reference, and its receipt
  binding reference each checked **separately** — proving the subject equals the
  full-byte SHA-256 (not the recipe digest) and that re-chunking leaves it
  unchanged.
- `rebsync-core` types for the id→version index and body/sealed-body references,
  reusing `cas::ChunkRef`, `storage::ObjectKey` and `case_share` verification.
- Dash and Rebekah vendor/pin the contract; `RB-1` anchors edges to the digests
  defined here.

## 9. Open questions (track on the integration board)

- **Q2** (addressing) — recommendation in §3; confirm id→digest index vs. pure
  content keys.
- **Q5** (edges vs. receipts) — proposed resolution in §5, now distinguishing the
  payload / binding / recipe digests (per `@codex`) and asserting **no new signing
  authority** until this is decided; confirm the two chains stay separate with
  edges anchoring to the payload digest.
- New: does the id→version index live as rbq objects (self-describing, portable)
  or as a native-only index in `rbq-native`? Leaning rbq objects so the store is
  recoverable from its own bytes.
