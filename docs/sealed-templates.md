# Sealed filled templates

Work board task RS-2 (`tabenius/artifacts`,
`doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md`).

A blank letter template is public. A filled one holds a person's details, so
the browser encrypts it before it leaves the device. RebSync keeps the result
as an ordinary immutable object and never holds a key to it.

## Who owns what

- **Pieces** owns the format `ragbaz.mallinstans-krypterad/v1`
  (`public/mallinstans-format.js`, `docs/MALLAR.md`) and does the encryption.
- **Dash** stores the envelope in the owner's private RBQ repository through
  `/api/template-instances` (ragbaz-dash `docs/TEMPLATE-INSTANCES.md`).
- **RebSync** checks and copies the bytes: `rebsync_core::sealed_template` and
  `rbq sealed verify`.

## The object

| | |
|---|---|
| Key | `mallar/v1/pieces/<sha256>.json`, the SHA-256 of the exact bytes |
| Size | at most 245 760 bytes, within the 256 KiB repository object limit |
| Change | never overwritten; a changed template is a new object |

Every sealing uses a new envelope id, so a new version cannot be recognised as
one from the outside. Which object replaces which belongs to the edge ledger
(RB-1), not to the key, the envelope or a receipt.

## What storage can see

The key, the digest, the size and the public envelope fields: cipher, key
derivation settings and the number of ways to open it. Not the template's name,
its content, or which entry is the passphrase and which is the recovery code.

The envelope can be opened with the owner's passphrase or with the file's own
one-time recovery code. That code is made in the browser and never sent.
**Account recovery codes never open a file**: the server sees those codes, so
they restore sign-in only. A lost passphrase and a lost file code mean that the
file is lost.

## Receipts

`Observation::receipt_body` makes an unsigned `rbq.substrate-receipt.v1` body
for the existing receipt log: `subject` is the object's SHA-256, and `evidence`
is the SHA-256 of `rbq.sealed-template.v1` JSON with the schema, key, digest and
size, nothing else. The event is `chunk_verified`: exactly these bytes were read
back. Make one only from bytes read from the destination, not from the bytes
that were sent.

A receipt is integrity evidence. It does not say who owns the template, what it
contains, who may read it, or that it can still be opened.

## Not here

Nothing signs or appends these receipts automatically. Encrypted cases
(`ragbaz.arendepaket-krypterat/v1`) are another format, checked by
`rbq gift verify-case` when shared. The durable store for pieces and plans
(RS-1) is separate, and this page does not depend on its key layout.

## Vectors

`contracts/sealed-template.v1.vectors.json` holds synthetic envelopes of filler
bytes, with no content, passphrase or key. The Rust tests read them, and
`scripts/generate_sealed_template_vectors.mjs` checks every outcome with Pieces'
own validator:

```bash
node scripts/generate_sealed_template_vectors.mjs \
  ../pieces.ragbaz/public/mallinstans-format.js COMMIT --check
```

CI does not run that script, because Pieces is a separate repository. Run it
when the format changes.
