# Seedling capsules ↔ RBQ evacuation

**Status:** portable integration candidate; no automatic sync, remote upload,
receipt, signing, or production recovery claim.

## Ownership

`ragbaz-common/src/preservation/seedling.js` defines the **browser-compatible**
ZIP32 store-only framing, SHA-256 manifest, bounded verification, and
`ragbaz.seedling-capsule/v1` representation. The same bytes must survive
Node, browser, Edge worker and native host.

`rebsync-core::seedling::exact_seedling_unit` is a Rust/WASM-compatible
adapter: given a **previously independently verified** Seedling representation
and a caller-provided expected SHA-256, it recomputes the outer ZIP digest and
constructs an `evacuation::Unit` with `fidelity: exact` and
`exact_required: true`.

The adapter does **not** parse or verify ZIP interior entries, authenticate
origin, or authorize a destination. It must not be used as evidence that the
manifest is valid. The shared Seedling verifier performs those local checks;
future Rust native/WASM verification should read the same test vectors.

## Example flow

1. Browser Creator assembles an explicitly selected set of files, optionally
   including a `ragbaz.creator-workspace/v2` document.
2. Seedling validates paths and sizes, hashes each entry with Web Crypto,
   packs deterministic ZIP bytes, then independently verifies them.
3. The host gives RBQ the exact ZIP bytes and expected SHA-256. Rust verifies
   the **outer** bytes and produces a candidate unit.
4. The owner chooses confidentiality and ranking and separately authorizes
   a destination in an `rbq.evacuation-request.v1` request.
5. The existing evacuation planner determines which authorized, protected units
   fit the budget; no network operation occurs.
6. Only the authenticated executor can transfer, read back, validate and
   produce destination-bound receipts. Recovery exercises remain mandatory.

## Never collapse these meanings

- CRC-32: accidental corruption detection, not authenticity.
- SHA-256: exact byte identity, not proof of origin.
- `verifiedSeedlingCapsule`: local manifest integrity, not durability.
- `exact_seedling_unit`: a candidate inventory unit, not permission to move it.
- `evacuation::Plan`: schedule only, never a delivered status.
- Placement receipt: must be independently authenticated and checked.
- Nostoi/WeftMark: optional lineage/evidence, not a substitute for restore.

## Execution

```sh
cargo test -p rebsync-core seedling
cargo check -p rebsync-core --target wasm32-wasip2
cargo check -p rebsync-core --target wasm32-unknown-unknown
```

The existing `rebsync-core` builds cover the Rust side; the shared ESM
module can execute in browsers or Node. The two formats/algorithms must be
qualified with byte-for-byte cross-language fixtures before claiming a
fully interoperable Rust verifier. No Python is required inside the capsule.

## Browser-facing Rust/WASM binding (experimental)

`rebsync-core::browser_api` exposes two target-neutral JSON functions:
`plan_evacuation_json` calls the *existing* `evacuation::Request::plan`
without starting a transfer, and `seedling_unit_json` constructs a candidate
exact inventory unit from locally verified representation bytes. With the
optional `web-bindings` Cargo feature and the
`wasm32-unknown-unknown` target, wasm-bindgen exports JavaScript-callable
`planEvacuationJson` and `seedlingUnitJson`.

```sh
rustup target add wasm32-unknown-unknown
cargo test -p rebsync-core --locked browser_api
cargo build -p rebsync-core --locked --target wasm32-unknown-unknown --release --features web-bindings
# Generate ESM glue using a wasm-bindgen CLI compatible with Cargo.lock:
wasm-bindgen --target web --out-dir ./dist/rbq-wasm target/wasm32-unknown-unknown/release/rebsync_core.wasm
```

The shared TypeScript/ESM wrapper in `ragbaz-common` accepts the explicitly
initialized generated module. It validates capsule bytes using Web Crypto and
checks Rust's returned unit identity. The browser does not automatically
contact any peer and cannot pretend that the `evacuation-plan` is a verified
receipt. A dedicated `RBQ Browser Binding` workflow compiles the WASM
feature; full browser integration and cross-runtime restore testing are not
covered by that compile-only qualification.
