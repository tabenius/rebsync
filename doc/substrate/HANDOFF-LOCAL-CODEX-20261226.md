# Local Codex handoff — RBQ / RebSync dogfooding
2026-12-26. Maintainer authorizes implementation until acceptance in #97. This is a briefing, not a replacement for the coordination board.

## Start here
Read AGENTS.md in every repo and https://github.com/tabenius/artifacts/blob/main/doc/plans/INTEGRATION-DASH-REBSYNC-REBEKAH.md. Fetch latest refs, inspect claims, coordinate with Claude before editing active branches. Never reset someone else's work. Check actual CI and PR state, not this snapshot.
```sh
git fetch --all --prune
gh issue view 97 -R tabenius/rebsync
for n in 90 91 92 93 94 98 99 100; do gh pr view "$n" -R tabenius/rebsync; done
gh pr view 103 -R RAGBAZ/ragbaz-dash
```

## Actual cloud changes
- #98 stacked on WS3 #92: zstd window_log_max(23), commit 1c0714f223487e81adea241b785a2f3c4e1e8a04.
- #99 stacked on WS1 #94: owner_only_permissions=false until verified, commit 6e2406cc708b37c998871db087e04cf2a19d6189.
- #100 stacked on #98: 16 conditional append attempts, commit 26b59a694f5cdac36b75cd2866ee6f565b8b9351.
All draft, uncompiled by cloud assistant; no merge or deployment. Review comments on #94, #92, #93. Read them. Integrate in dependency order or cherry-pick with owner agreement, not directly into main.

## P0 implementation sequence
1. Qualify WS1 and WS3 with cargo fmt --all -- --check, cargo test -p rbq-piece-store --locked, cargo test -p rbq-pubsub --locked, cargo clippy for touched crates. Add regression tests for excessive zstd window, contention exhaustion, permissive existing directories, observe-only opening, publication crash/retry. Validate ownership and permissions with explicit trusted ancestor assumptions; never claim encryption or power-loss durability without proof.
2. Finish WS4 #91 and reconcile WS3/WS6 validators and key mapping. WS3 currently chain/piece-ID/channel/DIGEST with segment envelopes; WS6 chain/piece.ID.channel/DIGEST with bare entries. Adopt one authoritative shared codec and explicit entry/segment mapping, no silent dual namespace. Preserve frozen rbq.chain-entry.v1 and nostoi-v1 canonical JSON digest. Deterministic CBOR/zstd are representation only. Test cross-crate vectors, including Unicode, invalid input and late parents.
3. WS3 requires atomic version-conditional append, WS1 advertises transactions=false. Implement real local transactional index or enforced single-writer host supervisor with crash recovery. Never simulate CAS by list then append. Consider SQLite transaction index with immutable payloads written and verified before committing references; recover orphan payloads safely. Test two processes, concurrent same-author allocation, restart and injected failure. Keep backend capability declarations honest.
4. Finish WS2 #90 and WS6 #93. Authorized replica sync with interrupted transfers, digest verification, concurrent heads, idempotent retry, bounded errors and last-good timestamps. Distinguish missing/unreachable/unauthorized/corrupt. Keep observe-only nonmutating. Do not expose credentials in shell or logs.
5. Wire real supervisor to Rebekah and shared Dash ShellSource (#103; check latest). Shell renders observations and capabilities, no credential ownership or direct network access. Reuse shared components, integrate Pieces offline authoring (WS5), do not duplicate codecs or UI. Preserve per-viewer authorization.
6. Implement durable consumer checkpoints after successful effects, bounded retries/deadlines/backoff, incremental inventory and replay; benchmark 1k/10k objects/events. Preserve late concurrent arrivals. Explicitly document delivery semantics, no exactly-once claim without atomic effect/checkpoint.
7. Execute #97 acceptance: real RBQ CLI/API offline artifact write, restart and read same bytes, inspect via both shells, disconnect and write revision, reconnect authorized replica, interrupt/resume, verify digest and receipts, preserve concurrent heads. Use isolated synthetic repositories first, then authorized actual local host. Capture commands, versions, exit codes, evidence and known limitations. No fake live data.

## Coordination and release
Claim bounded tasks on board, update with commits/PRs/tests and blockers. Keep Q5 signing open and existing authorization boundaries. No production deploy without applicable approval; Dash deploy marker is [deploy-dash], ordinary merge is not deployment. Do not merge incomplete drafts. Continue through all acceptance criteria, not merely review. If a local capability is absent, record exact blocker and proceed with independent tasks. Report back to Claude and #97.
