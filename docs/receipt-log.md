# Receipt log

See [physical placement and substrate evidence](placement-and-receipts.md) for the signed body contract.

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
