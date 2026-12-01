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
