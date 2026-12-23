# RS-1 · Immutable piece and provenance bindings

Draft for [integration milestone 1](https://github.com/tabenius/artifacts/blob/main/doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md).
A reader can reopen the exact bytes selected for a piece, draft, change set or
provenance edge, even after a later edit. No new endpoint, migration or rollout.

## Review decisions

* Q2 proposal — use existing domain-scoped CAS keys and a rebuildable private
  index from a logical reference to **all** binding references. Keying directly
  by logical ID makes lookup simple but risks overwrites and leaks names.
  An index adds a lookup and needs its own recovery copy. Two offline edits
  remain two candidates. Never select one by arrival time.
* Q5 proposal — RB-1 owns edge identity, policy, canonicalization, signing and
  attestation checks. RebSync verifies stored bytes and signs only storage
  observations through the existing [receipt log](receipt-log.md).
  Neither proposal is a maintainer decision.

## Wire profile for RB-1 and Dash

Use [RebSync core at 74ec3d1](https://github.com/tabenius/rebsync/tree/74ec3d122b5a10a63b2b79bec33f8e835ccbe9f8/crates/rebsync-core/src)
`Cas`, `ChunkRef` and `SignedReceipt`. Store the payload and a separate binding
as two immutable chunks in the same explicitly authorized domain. Both use
`cas/v1/domains/<domain>/chunks/sha256/<first-two>/<sha256>`. The binding's
ChunkRef pins a revision. The following synthetic binding describes the five
UTF-8 bytes `hello` with no newline.

```json
{"schema":"rbq.piece-binding.v1","kind":"node","id":"draft:demo","payload":{"domain":"0123456789abcdef0123456789abcdef","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5}}
```

Encode compact UTF-8 JSON with exactly the field order above and no trailing
newline. Binding limit 1024 bytes. Reject alternate spellings and extra fields.
Only inert IDs enter a binding. Never join them to a filesystem path or URL.

* `node` uses `piece:`, `draft:` or `change-set:` plus 1–128 ASCII letters,
  digits, hyphens or underscores. Use opaque IDs. Plans use a piece or draft
  body until an explicit plan scheme is agreed. The payload is the exact
  nonempty saved revision, at most 64 MiB (one existing CAS chunk).
* `provenance.edge.v1` uses the 64 lowercase hex edge ID issued by RB-1.
  The payload is the complete [edge envelope](https://github.com/tabenius/artifacts/blob/main/doc/plans/PROVENANCE-ENVELOPE.md)
  as supplied, at most 64 KiB. Preserve direction, relation, authorization,
  chain fields and optional attestation verbatim. Check the top-level
  `envelope` and `id` against the binding. The payload digest includes the
  embedded ID and can differ from the canonical edge ID. RebSync never
  recomputes or endorses that claim. RB-1 must validate the full envelope
  before publishing and before using it as authority. The board and envelope
  currently differ on relation names. Do not silently translate them.

## Write, verify and recover

1. Resolve the viewer and domain outside this API. Deny uncertain access before
   looking up IDs. Require private authorized storage for both chunks. CAS is
   not encryption. Do not pass filled templates or secrets through this profile.
   RS-2 has separate client sealing requirements.
2. Publish payload then binding with immutable create and verified reuse.
   A failed second write can leave an unindexed payload. Retry identical bytes
   without overwriting. The caller must provide an authorized, immutable backend.
3. After verified readback, append a `chunk_verified` receipt with subject =
   payload SHA-256 and evidence = binding SHA-256. Retain the binding as the
   evidence document. Verify signature with an independently enrolled key,
   expected chain and both digests. Separately check succession and checkpoint
   through ReceiptLog. A matching receipt alone proves neither freshness nor
   access, successful replication, evidence quality or current availability.
4. Only then expose the private index entry. Retain the binding reference,
   receipt and trusted checkpoint independently. Failure before receipt or
   index completion is pending, never success. Neither the index nor this
   multi-object sequence is a new transaction in core.
5. For offline recovery, read the pinned binding from the selected local CAS,
   check its domain, expected kind and ID, then verify its payload and receipt.
   Missing or corrupt data stays unavailable until an authorized replica supplies
   verified bytes. Readback materializes one bounded payload plus metadata.
   Rebuild the private index only from retained, authorized bindings. An
   untrusted listing cannot establish completeness or grant access.
6. Updates create new bindings. RB-1 records origin, supersession, retraction
   and restoration as append-only edges. Reverting to identical bytes reuses
   a binding while distinct ledger events preserve history. A reading link
   needs a pinned binding plus a current grant. A digest alone grants nothing.

## Acceptance

Run `cargo test -p rebsync-core --locked piece_store`. Check the example bytes,
idempotence, divergent revisions, edge round trip and rejection of mismatched
domain, identity, malformed metadata and unrelated receipts. Existing CAS and
receipt formats stay unchanged. No writes to Frog, no network and no new keys.
