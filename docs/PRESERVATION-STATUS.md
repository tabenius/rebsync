# Shared preservation status — experimental v1

The existing local `rbq --json status` is a private diagnostic report: it can
include filesystem paths, repository details and journal evidence. It is not
a suitable wire payload. The opt-in command:

```sh
rbq --json status --operator-view
```

uses the same native layer collector, without Git repository discovery, and
constructs an allowlisted, bounded projection for future Rebekah/Dash views.
The canonical [contract](../contracts/rbq-preservation-status.v1.json) records
the vocabulary. It exports only six established layer categories, normalized
timestamps, counters and fixed state labels. No paths, repo identities,
journal locations, arbitrary reasons, remote addresses, credentials or object
IDs are included. Counters are unsigned decimal strings so a JavaScript client
does not lose precision. A missing statistic is not a zero. Coverage counts
layers with complete counter data, not protected files.

Native historical mirror evidence becomes `mirror-recorded`, not proof of
current remote availability. No restore is performed; restore_verification is
always not-assessed. Do not equate no attention flagged with verified backup.
The command returns 2 for a valid projection that needs attention, 0 otherwise;
a host must check JSON/schema separately from exit status. Failure stderr can
contain local details and is not part of the projection.

The command neither pushes observations nor adds a service. The host still
owns identity, authenticated access, bounded invocation/transport, freshness
and the explicit decision whether to disclose even aggregate counts. No
connector grant automatically becomes a storage or restore grant. Keep the
existing LAN status and private CLI behavior unchanged. The later consumer
must pin this contract and test its parser and refusal behavior; no consumer
is enabled here.

Run cargo fmt --all -- --check, cargo test --locked for applicable storage
features, and a real fixture-backed CLI smoke. Independent encrypted
S3 recovery remains a separate gate; no new cryptography or backup engine.
