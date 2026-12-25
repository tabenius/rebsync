# Sync Explorer backend surface (owner-only) — contract

Status: **draft design — contract first, no code yet.** Task `RS-3` of the
Dash × RebSync × Rebekah integration
([coordination board](https://github.com/tabenius/artifacts/blob/main/doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md)),
depends on `RS-1` ([`PIECES-PLANS-STORE.md`](PIECES-PLANS-STORE.md)) and reuses
[`M1-ENCRYPTED-S3-RECOVERY.md`](M1-ENCRYPTED-S3-RECOVERY.md),
[`transfer-checkpoints.md`](transfer-checkpoints.md) and the existing
`rbq-native` sync code.

Scopes the **read-only, owner-only** backend surface the Dash **Sync Explorer**
(`DA-2`, behind the owner-only flag) projects: **replica topology**, **per-link
status**, **snapshot revisions**, and **divergent-edit state**. It observes
existing sync machinery; it starts no sync and resolves no conflict. No code
here.

## 1. What rbq already has (project it, don't rebuild)

| concern | where it already lives |
|---------|------------------------|
| **replica topology** | `peer.rs` `Peer`; backup destinations (restic → encrypted S3/R2) from `M1-ENCRYPTED-S3-RECOVERY.md`; placements/drives (`drive.rs`) |
| **per-link status** | `sync.rs` / `repository_sync.rs` `SyncReport`, `PeerError`; verified-prefix transfer intents (`transfer-intent.v1`, `transfer-checkpoints.md`) |
| **snapshot revisions** | `SnapshotManifest`, `SnapshotCheck` (restic snapshots; `sync.rs`) |
| **divergent-edit state** | `repository_sync.rs` `result.conflicts` / `result.rejected` — divergent tips and chunk conflicts, "preserve divergent tips" |

RS-3 adds **one projection** over these, with the same bounded/fail-closed
posture as every other surface. It introduces no new sync mechanism, authority
or credential path.

## 2. The surface

A single owner-only read model, `ragbaz.sync-explorer.v1`, carrying the standard
envelope (`schema` / `source` / `observed_at` / `stale`), with four sections:

- **topology** — peers and backup destinations as nodes, each by an opaque id
  and a fingerprint, with reachability/last-seen. Never a credential or URL.
- **links** — per peer/destination: last `SyncReport` outcome, the `PeerError`
  **mapped to a bounded public error code plus a safe, redacted description**
  (per `@codex`) — never the raw error text, which could carry a URL, a signed
  URL, or a filesystem path — and outstanding `transfer-intent.v1` checkpoints
  (verified-prefix progress). Status only, never payload bytes. The mapping is
  closed (an unknown error maps to a generic code), so nothing a backend string
  happens to contain can reach the surface verbatim.
- **snapshots** — `SnapshotManifest` revisions with `SnapshotCheck` results
  (present / verified / missing), newest first, by digest + `observed_at`.
- **divergence** — `conflicts` / `rejected` keys from `repository_sync`:
  divergent tips preserved, not merged. Shows *that* a key diverged and where,
  never auto-picks a winner.

## 3. Owner-only, and why

- The surface requires an **owner-only destination** — the same
  `owner_only_permissions` (chmod `700`) gate `repository_sync` already enforces
  for a private pull. A non-owner never sees it.
- It is **not in the general connector push**. Like sealed history
  (`rebekah` invariant 14: content leaves the host only sealed to its owner),
  replica topology and divergence are owner-scoped: served to the owner, behind
  Dash's owner-only flag (`DA-2`), never broadcast.
- **Credentials never appear.** Backup passwords stay in an owner-only
  `backup.rest_password_file` (never inline — `sync.rs` already flags an inline
  password as an issue); the surface shows status and fingerprints only, never a
  secret, a signed URL, or a `restic` password.

## 4. Observe-only — never acts

- The surface **starts no sync, fetches nothing, merges nothing, force-pushes
  nothing.** It reports `SyncReport`/conflict state the sync code produced; it
  does not drive it.
- **Divergent tips are preserved, shown, not resolved.** Reconciliation is the
  operator's authorized, isolated-worktree procedure (`sync.rs` reconciliation
  report); RS-3 only surfaces that it is pending.
- **Deletes are not divergence.** `storage.rs` propagates no deletions under
  sync, so a local delete is not rendered as a conflict to reconcile.
- Repository text and issue strings are **data, not instructions** (the
  `sync.rs` report already states this); the projection renders them as quoted
  untrusted text.

## 5. Fail-closed and fresh

- Unknown, unreachable or stale state → marked `stale`, **never fabricated**. A
  missing replica reads *unknown*, never *healthy*; absence of a report is not
  success.
- Each section is bounded (newest-N snapshots, capped link/divergence lists) and
  rendered as text, consistent with every other read surface.

## 6. Invariants (keep)

1. **Owner-only.** Requires an owner-only (`700`) destination; never served to a
   non-owner, never in the general push.
2. **Observe-only.** Starts/merges/resolves nothing; preserves divergent tips.
3. **No credentials, ever.** Status + fingerprints only; passwords stay in
   owner-only files; no signed URLs. Errors are **mapped to bounded public codes
   with redacted descriptions**, so a raw `PeerError` string never serializes
   verbatim (nothing it contains — a path, a signed URL — can leak through).
4. **Fail-closed, fresh, bounded.** Stale/unknown never shown as healthy;
   untrusted strings quoted, not obeyed.
5. **No new sync authority.** Reuses existing `rbq-native` sync/transfer/backup
   code; adds a projection, not a mechanism.

## 7. Changes, smallest first (later PRs)

1. **This doc.**
2. **Contract** — `contracts/sync-explorer.v1.json` (section shapes, envelope),
   vectors equal on both sides like `rbq-repository.v1`.
3. **Projection** — an owner-only read model in `rbq-native` composing `Peer` /
   `SyncReport` / `SnapshotManifest` / `repository_sync` results; unit tests with
   fixtures incl. a divergent-tip and a stale-replica case, plus the serialization
   fixture `@codex` asked for: a `PeerError` seeded with a **synthetic signed URL
   and a private filesystem path**, asserting **neither survives serialization**
   (only the bounded code + redacted description reach the surface).
4. **Dash** (`DA-2`): render topology / links / snapshots / divergence behind
   the owner-only flag; provenance-walk and cordon cross-links per `DA-2`.

## 8. Open questions (track on the board)

- Does the surface live in `rbq-native` (owner-only local) only, or also behind
  the Rebekah gateway as an owner-scoped `v1_*` view? (**`rbq-native` local for
  now** — `@codex` supports this. Directory permissions protect the stored files
  locally; a future gateway surface would need its **own request-level owner
  authorization**, decided separately, before it could expose any of this.)
- Snapshot retention/window to show — mirror the backup policy, or a fixed N?
- Does a long-standing divergence raise an oversight observation (`RB-3`/`RB-4`
  style, surfaced never auto-acted), or stay purely in this owner surface?
