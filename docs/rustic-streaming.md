# Rustic host and streaming boundary (experimental)

The native Rustic adapter is reusable as a library, and the worker exports
a bounded read-only stream over inherited stdio. Android can embed the
library in a private app service (Tauri/JNI or Binder); desktop RBQ can
launch the worker as a child. WASM clients use the independent
rbq-stream-wire crate through host-provided byte streams, not filesystem
or arbitrary network access. A full WASI Rustic compile is an exploratory
non-gating probe, not a claim of browser support.

The worker accepts one owner-created grant JSON file (schema
rbq.rustic-stream-grant.v1, grant 32 lowercase hex, absolute local
repository path, absolute private password_file path, exact 64-hex snapshot,
relative regular-file path). Grant file and ancestors must be trusted.
Never give an untrusted caller the grant file, worker environment or
direct process-launch capability. On Windows ACLs are the caller's
responsibility. A grant ID is not a bearer token. No credential or path
is accepted from an IPC request. The worker does not listen on a socket,
write a repository, prune, or serve arbitrary paths. Run only on a trusted
private channel with bounded lifetime. Repository index and upstream
decompression may require more memory than the 64 KiB wire frames.

Protocol: each frame is type u8, payload length u32 BE, then payload.
One request per connection. Type 1 JSON request (schema rbq.stream-read.v1,
grant, offset, length); type 2 echo; type 3 raw bytes (1..65536); type 4
JSON final report (schema rbq.stream-report.v1, grant, offset, length,
sha256); type 5 fixed generic error. Request/metadata max 4096 bytes;
range max 16 MiB, offsets within JS safe integer range; exact length
and no overflow. A zero-byte range is valid. Backpressure comes from
blocking reads/writes; no unbounded output queue. Close or kill the
worker for cancellation. Never publish staged bytes on failure, EOF or
mismatched trailer. A trailer is an observation of transmitted bytes,
not proof of the original content; pass an independently trusted range
digest or verify the assembled whole representation against CAS.

Generic Read/Write is the integration boundary: process pipes, private
Unix-domain socket pairs or host-mediated channels may carry the same
frames. No socket listener, authentication layer, WASM JS binding, or
Android APK integration is enabled yet. Remote sockets require explicit
authentication, TLS, per-object grants, timeouts, resource limits and
revocation. Browser WASM cannot open Unix sockets directly.

CI cross-links ARM64, ARMv7 and x86_64 Android with NDK API 24 (build
qualification only, not a runtime test), checks the portable wire on
browser WASM and WASI, and probes the full native stack separately.
The existing desktop interoperability fixture remains. Versions of
Rustic are directly pinned; the evaluation still generates its
transitive lock per run. Do not change the production engine yet.

## RBQ client

`rbq stream-read --worker /absolute/path/rbq-rustic-worker --grant-file
/absolute/private/grant.json --grant <opaque-id> --offset 0 --length N
--sha256 <independently-known-range-digest> --into /private/new-file`
uses inherited pipes, stages output, checks the independent range digest
and worker exit, refuses trailing bytes and existing targets, and applies
an explicit time limit (default 60 seconds). The worker is an explicitly
trusted local executable, not an arbitrary command supplied by a remote
client. The protocol crate lives in the main Cargo workspace and is also
shared with the native evaluation. Publication does not claim directory
fsync or whole-file recovery for partial ranges.

## Browser/WASM and local sockets

The optional wasm feature exposes a WasmRangeVerifier with incremental
frame acceptance and an independent range digest. The host supplies each
bounded frame and calls finish only after clean EOF; the module returns
verified bytes and never opens a socket or acquires repository credentials.
The range is staged in memory (at most 16 MiB plus JS/WASM copying).
The native implementation and the WASM module share the same Verifier.
CI builds the actual cdylib and runs compiled bindings under Node; this
is not a deployed browser endpoint. Native Unix socket pairs have a real
round-trip test using the same frame protocol. Android may use the native
library and host-managed channels instead of child executables.

The native IPC workflow seeds a disposable encrypted repository with Restic,
then uses the actual RBQ CLI and Rustic worker to read an independently
hashed subrange; it checks refusal for wrong digest, wrong grant, invalid
range and pre-existing destinations. This test never uses real credentials.

The browser host adapter is `crates/rbq-stream-wire/web/host-stream.mjs`.
Its receiveRange function consumes a standard ReadableStream of bytes and
the compiled WASM module. It handles arbitrary transport chunk boundaries,
bounds frame allocations, rejects trailing/truncated bytes and only returns
the verified range after EOF. The caller supplies an authenticated channel
and cancellation/timeout policy. This is not a network server or a CORS
configuration. No browser receives repository passwords. The Node test runs
the actual compiled verifier through this adapter.
