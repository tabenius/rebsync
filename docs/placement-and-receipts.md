# Physical placement and substrate evidence

Status: experimental local APIs. No pack writer, sealed codec, chain persistence,
remote peer exposure or garbage collection is enabled.

## Logical identity versus physical placement

The S1 ChunkRef identifies exact original bytes in an authorized domain.
[raw-placement.v1](../contracts/raw-placement.v1.schema.json) identifies a
candidate placement in a trusted, operator-selected store (opaque 32-hex ID).
It contains no hostname, credential, arbitrary path or request-provided URL.
Loose objects use the S1 key. A raw pack is an immutable byte string addressed
as cas/v1/domains/<domain>/packs/sha256/<first-two>/<digest>. A placement names
its size (maximum 64 GiB), offset and exact chunk reference; the slice length
is the chunk length, and checked arithmetic prevents overflow. The caller
must bind the store ID to an actual authorized backend. Range reads are in
at most 1 MiB blocks; content SHA-256 is checked before returning any bytes.
A slice verification is not verification of the entire pack.

The placement index will be rebuildable and nonauthoritative. Losing it
must not destroy the only record of a blob's identity. No physical pack is
created by this implementation. The pack manifest, encryption and compaction
protocols require further conformance fixtures.

## Signed substrate receipt

[substrate-receipt.v1](../contracts/substrate-receipt.v1.schema.json) is a
Nostoi-inspired signed observation envelope. It is not Nostoi wire compatible.
It intentionally separates local chunk verification, blob verification,
snapshot readability, repository checking, restore comparison and checkpoint.
The evidence field addresses separately retained evidence; it does not prove
that a verification really occurred. Do not label snapshot readability as
recovery. Retain the report and the expected input identity, not merely the
digest of a success string.

Body ID: SHA-256 over ASCII rbq.substrate-receipt.v1 followed by NUL, then
32 ASCII chain hex, sequence u64 big endian, predecessor flag byte (0 absent,
1 present; if present append 64 ASCII hex predecessor body ID), 64 ASCII
subject hex, 64 ASCII evidence hex, one event code (1..6 in schema order),
observed_ms u64 big endian. Sign the 32 raw digest bytes with Ed25519; signer
is SHA-256 of raw 32-byte public key, and signature is 128 lowercase hex.
Genesis sequence 0 must have no predecessor. Successor verification pins a
trusted key and exact previous entry; chain and sequence must match.
The clock is claimed, not trusted. Key enrollment, chain storage, durable
append, fork handling, rotation and independent checkpoint witnessing are
separate future contracts. Valid signatures cannot prove freshness or
detect a truncated valid tail absent a separately retained checkpoint.

## Remaining orthogonal substrate contracts (design gates)

| Contract | Required semantics before activation |
|---|---|
| storage-capabilities.v1 | backend identity, tested range/conditional-create/durability guarantees; no claim based on library name |
| representation.v1 | original digest/length, codec version, encoded digest/length, authenticated encryption and key epoch, nonce policy; no plaintext hash namespace on untrusted remote |
| pack.v1 | immutable encoded records and rebuildable authenticated index; reject overlap, overflow and unbound slices; no compaction until recovery tests |
| placement.v1 | generalized representation locations, trusted store selection, pack offset/encoded length; raw-placement is the first restricted profile |
| transfer.v1 | exact source/destination identities, verified ranges, resumable transfer ID, persisted receipts and idempotent finalization |
| lease.v1 | protection of staged roots/transfers, expiry and fencing; no assumption that local time supplies global coordination |
| checkpoint.v1 | complete retained root set, epoch, parent and signed chain anchor, external witnesses |
| recovery-receipt.v1 | exact expected root, engine/version, independent destination, comparison method, missing/extra/changed counts, evidence digest and result |
| backup-engine.v1 | selected implementation, opaque repository identity, snapshot identity, distinct verification stages and typed errors |

Every wire contract must have bounded parsing, canonical identity vectors,
independent tests and version negotiation. Unknown formats must remain
preservable as opaque bytes. No automatic migration or shared-chunk deletion.

## Immutable receipt log and independently retained checkpoints

The receipt log is an additive local API. A trusted caller binds one domain,
one chain and one enrolled Ed25519 verification key. Store sequence slots at
cas/v1/domains/<domain>/receipts/<chain>/sequence/<20-digit-sequence>.json.
Each slot is bounded to 8192 bytes and immutable under the storage contract.
Appending requires an explicitly supplied previous checkpoint or an explicit
genesis request; verify predecessor body ID, signature, chain and sequence,
then use atomic create-if-absent and verify the winning bytes. Repeating an
identical append is idempotent. A different signed winner is a fork conflict,
not permission to overwrite or silently choose one.

[receipt-checkpoint.v1](../contracts/receipt-checkpoint.v1.schema.json) is a
small anchor to a specific signed observation. Keep it independently (other
device, separate administration or future Nostoi witness). It detects a
missing/replaced pinned observation but does not detect a newer unobserved
tail, establish global ordering, or protect against an already compromised
signing key. The chain ID must be unique within its trust context and bound
externally to its domain; domain is not part of the signed body. A checkpoint
is not itself an authority proof. No key generation/rotation, automatic
witnessing, production logging or root-retention checkpoint is enabled.
