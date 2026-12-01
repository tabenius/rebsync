# Contract architecture: semantic interfaces and transport profiles

Status: additive pilot; no changes to legacy protocol identity or production
authorization. The typed verifier API is segmentation-independent. A host must
still bound memory, calls, quotas and time. It may supply any accessible
sequence of bytes, including an empty fragment, without changing the result.
Neither 64 KiB nor 16 MiB is a semantic maximum. The historical JSON/stdio
v1 adapter retains its deployed policy for compatibility; do not silently
reinterpret old peers. New profiles negotiate limits explicitly.

Use WIT for portable component APIs and canonical ABI, not as a socket
protocol. Resource handles are capability-scoped session state, not serializable
IDs. For HTTP use explicit OpenAPI bindings; JSON Schema describes wire values,
not operations or state transitions. AsyncAPI describes asynchronous messages
and channels; use explicit mappings, not claims that WIT automatically generates
a correct network protocol. Protocol Buffers/Connect/gRPC may serve binary RPC;
Smithy is a useful comparison for protocol-agnostic service models.

Single typed contract IR pilot: generate WIT, JSON schemas, TypeScript/Gleam
value models and the proposed OpenAPI projection deterministically. Keep
implementation and business invariants in testable code. Do not generate
unreviewed authorization, arbitrary setters, or compatibility shims by
guessing. Mutators represent semantic commands (stage, verify, publish,
append, abort), accessors are typed observations, immutable values have no
generic mutation methods. Effects, preconditions, idempotency, failures,
ownership, confidentiality and evidence must be explicitly specified.

Gleam is useful for policy/orchestration and readable differential oracles
(targets BEAM and JavaScript); it is not assumed to be a native WIT compiler.
Map full u64 to canonical decimal strings in JSON/TypeScript/Gleam DTOs,
not JS Number. Glither is the existing RAGBAZ policy DSL: keep its typed
IR, capability membrane and disposition logic separate from the service IDL.
Explore a small preservation dialect only after defining the policy semantics
and differential tests. No new syntax is declared implemented here.

The native JSON framing adapter exposes FramePolicy and the explicit
send_request_with_policy / serve_one_with_policy / receive_with_policy
functions. The policy is selected by the trusted host before connection;
it is not negotiated automatically by legacy v1. The u32 length prefix
and JSON safe-number profile remain encoding constraints, not WIT limits.
Legacy wrappers preserve behavior. The caller must choose safe memory
budgets; the typed verifier itself has no fixed fragment size.

## Substrate host interfaces

The [review-stage WIT package](../contracts/proposed/wit/substrate.wit)
formalizes existing content identity and planned host-mediated APIs:
reader/writer, verified range sessions, staged publication, physical
placement, evidence chain access/append, transfer receiver and separate
backup/recovery jobs. It is parsed by actual wit-bindgen in CI, but the
host implementations are not yet supplied. A read-only world has no
write capabilities. Never infer authorization from a digest, resource
representation or caller-supplied identifier. A selected capability is
enrolled by the host. Mutators have explicit intent and failure semantics;
there is no arbitrary set-property, raw storage key, path or delete call.
The proposed package is not the existing v1 JSON wire contract: adapters
must preserve schema versions and enforce legacy arithmetic/size rules.

Use separate WIT packages for stable value types, host access interfaces,
and policy modules. Bind canonical identities to existing digest
preimages rather than hashing generated JSON or WIT text. Version and
attest generated artifacts and explicit protocol bindings independently.
A future WASI 0.3 world can use streams/futures if target runtimes pass
conformance; retain the resource-based profile for current WASI 0.2.

The native worker accepts an optional host-owned framing object in the
grant (metadata_bytes, data_bytes, range_bytes); RBQ accepts matching
--frame-metadata-bytes, --frame-data-bytes, --range-budget-bytes. No remote
client may increase its own budget. Legacy defaults apply if absent.
The real worker integration fixture tests both the old and an explicitly
selected larger frame, including mismatch rejection. Component CI also
transpiles the actual WIT component with Jco and exercises resource calls
with BigInt offsets and differing fragment sizes; generated Gleam DTOs
are compiled on both JS and BEAM targets.
