# RS-1B / RS-1D · Immutable revision bindings

Implements the [§5a cases](https://github.com/tabenius/artifacts/blob/main/doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md) using the existing CAS and blob recipe.
Derived from the [#78 experiment](https://github.com/tabenius/rebsync/pull/78).
[RS-1 scope](https://github.com/tabenius/rebsync/pull/79) remains with Claude.
No background replication, ACL decisions or live migrations.

## Binding

Compact UTF-8 field order is normative. The synthetic node below stores the
five bytes of `hello` with no newline.

```json
{"schema":"rbq.piece-binding.v1","kind":"node","id":"draft:de00","payload":{"domain":"0123456789abcdef0123456789abcdef","sha256":"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5}}
```

- Domain selection and binding inventory must come from an authorized caller.
  Stable piece and draft names use 1–128 lowercase hexadecimal characters.
  Change sets use 1–128 ASCII letters, digits, underscores or hyphens.
  `d/9f3a2c71` resolves to `piece:9f3a2c71` in the selected domain.
  An optional hyphen followed by 1–128 lowercase ASCII letters, digits or
  hyphens is cosmetic. Prefer bare links to avoid disclosing a subject.
  Legacy aliases must be mapped before import. Link possession grants no access.
- `publish` and `publish_after` require `Content::Plain` (stored as `node`)
  or `Content::Edge` (stored as `provenance.edge.v1`). Route encrypted bytes
  to their dedicated sealed path. The known-schema check is a backup only.
  Reads use the stored kind and check it against the caller's expectation.
- `payload` is a whole-body descriptor with domain, SHA-256 and length.
  Empty nodes use SHA-256 of zero bytes and size zero without a chunk or recipe.
  Nonempty bodies up to 256 KiB use one matching CAS chunk. For more than 256 KiB,
  the next field `recipe` references the CAS object containing a
  `rbq.blob-recipe.v1` with 256 KiB chunks. In that case the logical payload
  descriptor must never be fetched as a single chunk. The maximum is 64 MiB
  per body.
- `read` collects the body in memory. `read_to` streams verified recipe chunks
  and checks the whole digest at the end. Write to a private temporary target
  and publish only on success. Even complete output may fail verification.
- Optional final `parent` is the prior binding digest. A new node version uses
  `publish_after`. Two children of one parent remain two candidates. No
  timestamp or list order resolves a conflict. Retain all roots, recipes and
  referenced chunks. Orphan cleanup must allow interrupted publishers to finish.
- `rebuild` accepts retained binding references, not a bucket of raw chunks.
  Pass false until every authorized page is present. A missing parent makes
  the result incomplete even if the caller reported a complete listing.
  Invalid, wrong-domain and unrelated pins also make it incomplete. They
  appear in `skipped` in deterministic order with fixed reason codes.
  Rebuilding metadata does not prove availability of payloads. Read each
  selected pin through `read` before recording verification.
- Receipt subject is the full payload digest. Receipt evidence is the binding
  digest. The receipt signer proves a storage observation only. Q7 relations
  belong to the governed envelope and are never rewritten here. Q5 remains open.

Run `cargo test -p rebsync-core --locked --offline piece_store`.
