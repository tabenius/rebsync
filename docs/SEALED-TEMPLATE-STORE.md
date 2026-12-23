# Sealed template instances in the pieces & plans store (RS-2)

Status: **reconciliation + contract record.** Task `RS-2` of the
Dash × RebSync × Rebekah integration
([coordination board](https://github.com/tabenius/artifacts/blob/main/doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md)),
building on `RS-1` (`docs/PIECES-PLANS-STORE.md`).

The finding: **sealed filled-template instances are already implemented** in
`rebsync-core` (`src/sealed_template.rs`, `contracts/sealed-template.v1.vectors.json`,
`rebsync-cli/tests/sealed_template.rs`). RS-2 does not rebuild them; it records
how that module *is* the sealed-object case of the `RS-1` store, and how it
reconciles with the `RB-1` provenance edges. No code changes here.

## 1. What already exists (confirmed)

`src/sealed_template.rs` is the verification-only store rules for
`ragbaz.mallinstans-krypterad/v1` — "a letter template filled in with a person's
details and encrypted in their browser":

| RS-2 requirement | implementation |
|------------------|----------------|
| schema | `SCHEMA = "ragbaz.mallinstans-krypterad/v1"` (format owned by Pieces, `docs/MALLAR.md`) |
| object key namespace | `KEY_PREFIX = "mallar/v1/pieces/"` — a validated `ObjectKey` subtree |
| **named by its own digest** | `observe_object(key, bytes)` requires the key to be the object's SHA-256 (`KeyMismatch` otherwise) → content-addressed, immutable |
| **digest + size only** | `Observation` = "all that storage may know about a sealed template: its name, digest and size"; canonical JSON is the receipt's retained evidence |
| **no server-side open** | "Verification only, without a key… It cannot open a template, and it cannot tell whether a passphrase or a file recovery code works." |
| receipts | `Observation::receipt_body(...)` emits an `rbq.substrate-receipt.v1` body (hash-linked `receipt.rs` chain) — integrity evidence, not an open |
| fits the rbq object limit | `MAX_ENVELOPE_BYTES = 245_760` (< `rbq_contract::MAX_OBJECT_BYTES` 262 144) |
| client-side crypto, bounded | `AES-256-GCM`; UUIDv4 id; 1–8 `passphrase` recipients, `PBKDF2`/`SHA-256`, 600 000–2 000 000 iterations; `deny_unknown_fields` throughout |
| file recovery ≠ account recovery | "v1 has passphrase entries only: the owner's passphrase and, optionally, the file's own recovery code. **An account recovery code is never one of them.**" |
| JS ⇄ Rust agreement | both validators pinned to `contracts/sealed-template.v1.vectors.json` |

## 2. Sealed templates are the `RS-1` sealed-body case

`RS-1` §4 defines a *sealed body* as ciphertext the substrate holds by digest +
size and cannot open. A sealed template instance is exactly that, with a fixed
format and key subtree:

- Stored as a content-addressed object under `mallar/v1/pieces/<sha256>` — the
  same "address by digest, immutable version" rule as any piece version, so no
  separate addressing mechanism.
- Append-only: a new fill is a new object (new digest); nothing is mutated in
  place. Supersession/retraction are **edge facts** (`RB-1`), never deletes —
  consistent with `storage.rs` (no sync propagates deletions).
- The receipt (`rbq.substrate-receipt.v1`) is integrity/preservation evidence,
  distinct from governance — the same two-chain split as `RS-1` §5.

## 3. Reconciliation with `RB-1` edges

A sealed instance participates in the provenance ledger **by digest only**, so
the edge store never holds plaintext or a key:

- `instantiates` — the filled instance instantiates its blank public template
  (prototype 14 "bound template"); endpoints are the template id and the
  instance's content digest.
- `shared_to` / `grants` — a recipient entry corresponds to a share; the edge
  references the sealed object's digest, never the ciphertext or the wrapped
  key. Revocation is a `retract` edge; the sealed object remains (history kept).

This matches `rebekah/docs/PROVENANCE-EDGES-SCOPE.md` §3 (edges anchor to rbq
digests) and the integration board's Q5 resolution.

## 4. Invariants (already enforced by the module; keep them)

1. **Client-side seal.** Encryption happens in the browser; the substrate stores
   ciphertext + digest + size and cannot open it.
2. **Immutable, append-only.** Objects are named by their digest; a change is a
   new object. No in-place edit, no sync-propagated delete.
3. **Plaintext refused.** `observe`/`well_formed` reject anything not of the
   sealed shape; `deny_unknown_fields` bounds the envelope.
4. **Recovery codes don't cross.** A sealed template's optional file recovery
   code is never an account recovery code.
5. **Receipts attest integrity, not authority.** A receipt says the bytes were
   read back and verified; it never asserts a piece is approved or shared.

## 5. Open items / follow-ups (track on the board)

- The remaining *integration* work (not RS-2 itself): when Pieces seals an
  instance, emit the `RB-1` `instantiates`/`shared_to` edges anchored to the
  object digest, and surface instances in Dash's Templates aspect (`DA-2`).
- Confirm with `RS-1`'s forthcoming `contracts/pieces-plans-store.v1.json` that
  `mallar/v1/pieces/<sha256>` sits cleanly within the store's key grammar (it is
  a valid `ObjectKey` subtree today).
- Nothing in this doc changes the sealed-template format or its vectors — that
  format is owned by Pieces (`docs/MALLAR.md`); RS-2 only records its place in
  the store and ledger.
