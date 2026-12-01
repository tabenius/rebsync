# Portable Data Foundations: Rust serialization (serde/JSON vs binary) — decision notes (as of 2026)

## Serde ecosystem roles and tradeoffs (baseline)
### Takeaway
- `serde` is the dominant Rust serialization *framework* (traits + derives), not a wire format: most “serde formats” are crates that implement `Serializer`/`Deserializer`. Choosing a format means choosing a crate + its invariants (self-describing vs schema-agreed, alloc/no_std, safety model). ([serde.rs](https://serde.rs/), [docs.rs/serde](https://docs.rs/serde/latest/serde/))
- For a fleet spanning browsers, Cloudflare Workers, containers, wasmtime/WASI, Android, and native Linux/macOS/Windows, treat **`serde` core compatibility** (`no_std`, `alloc`) and **format-specific runtime behavior** (allocators, recursion/depth, validation, determinism) as first-class constraints.

### Cited Findings
- Serde describes itself as a framework for serializing/deserializing Rust data structures efficiently/generically; data formats are separate crates implemented by the community (examples listed include JSON, CBOR, MessagePack, TOML, YAML, Postcard, BSON, Avro, etc.). — [Serde docs site](https://serde.rs/) and [serde crate docs](https://docs.rs/serde/latest/serde/).
- `serde` default features include `std`/`derive` (behavior varies by docs generation view); disabling defaults gives `no_std`-oriented builds: `default-features = false`, then opt into `alloc` when you need heap collections (`String`, `Vec`, maps) and note that some derive/deser behaviors (e.g. certain enum handling notes in older guidance) are affected by `std`/`alloc` choices. Cargo feature unification means any dependency enabling `std` can force std on. — [No-std support (serde.rs)](https://serde.rs/no-std.html), [Feature flags (serde.rs)](https://serde.rs/feature-flags.html), [docs.rs serde features](https://docs.rs/crate/serde/latest/features).
- `serde` is commonly paired with format crates; the “right” Serde format depends on whether you need human editing, cross-language schemas, compactness, zero-copy, or embedded constraints. — [Serde data formats list](https://serde.rs/).

### Inferences
- A portable “core” should minimize reliance on `std`-only behaviors; design data models so `no_std + alloc` is feasible where the host provides an allocator (many WASM/edge/embedded targets) and be explicit about optional `std` conveniences.
- Because feature unification is global, workspace-level dependency hygiene (pinning features) is part of portability, not optional polish.

### Gaps
- Exact `serde` 1.0.x MSRV/feature matrix details can drift; verify in the workspace `Cargo.toml`/lock and `docs.rs` for the pinned version you ship.

## Self-describing / human-friendly formats: JSON, TOML, YAML (and Serde JSON ecosystem)
### Takeaway
- `serde_json` is the ubiquitous Serde JSON implementation (widely used) but is **not a natural fit for `no_std`-only constrained cores** without an allocator story handled carefully; for heapless/no-alloc JSON parsing there are niche alternatives (`serde-json-core`, `core_serde_json`, `core-json`, `miniserde`) with tradeoffs (features, maintenance posture, API shape). — [serde_json crate guide (community)](https://generalistprogrammer.com/tutorials/serde_json-rust-crate-guide), [serde-json-core docs](https://docs.rs/serde-json-core/latest/serde_json_core), [core-json README/docs](https://docs.rs/crate/core-json/latest), [GitHub issue re no_std/alloc limits](https://github.com/serde-rs/json/issues/1040).
- **TOML**: `toml` crate (Serde integration) is the common path; recent major-line work emphasized performance and **`no_std` support** in that ecosystem direction (per project blog). `tomling` was announced abandoned in favor of `toml` crate. — [toml v0.9 blog (epage)](https://epage.github.io/blog/2025/07/toml-09), [tomling README/crates notes (abandoned)](https://crates.io/crates/tomling), [How to use toml crate](https://www.rustfaq.org/en/how-to-use-toml-crate-in-rust-toml-parser).
- **YAML**: `serde_yaml` is **deprecated/archived** (last release marked deprecated; repo archived Mar 2024 per sources). Migration paths commonly cited: `serde_norway` (hard-fork style), `yaml_serde` (YAML org maintained fork per some writeups), or `serde_yml` was used as a shim but is itself described as deprecated in favor of alternatives like `noyalib`/`serde-saphyr`/`yaml-rust2` depending on needs (typed Serde vs low-level). Choose carefully; avoid relying on the old C `libyaml` path assumptions from `serde_yaml` era. — [serde_yaml deprecation notes](https://openapps.pro/packages/serde-yml), [serde_yml docs/MIGRATION framing](https://docs.rs/serde_yml), [migration article](https://recursiveai.org/oneyaml/articles/serde-yaml-deprecated), [MojoAuth guide](https://mojoauth.com/dev-guides/parse-and-generate-yaml-with-rust).

### Cited Findings
- `serde_json`: “A JSON serialization file format…” (crate listing/guide summaries); no_std support is not a simple toggle in the same way as `serde` core in practice—community guidance has pointed to `serde-json-core` / other approaches for constrained cases; issue threads discuss desire for no_std+no_alloc and current limitations. — [serde_json guide](https://generalistprogrammer.com/tutorials/serde_json-rust-crate-guide), [serde-json-core](https://docs.rs/serde-json-core/latest/serde_json_core), [serde-rs/json#1040](https://github.com/serde-rs/json/issues/1040).
- `core-json` (non-allocating no_std JSON deserializer) positions itself as minimal/safe; notes alternatives like `miniserde` (alloc in practice historically noted) and `serde-json-core`. — [core-json docs](https://docs.rs/crate/core-json/latest).
- TOML: `toml` crate re-exports/works with Serde derives; `toml` v0.9 blog states a near-complete rewrite focused on performance, `no_std` support, and other improvements (project blog). `tomling` crate page states abandoned (2025-07-09) in favor of `toml` crate which gained needed capabilities including `no_std` direction per that note. — [epage blog](https://epage.github.io/blog/2025/07/toml-09), [tomling](https://crates.io/crates/tomling).
- YAML: `serde_yaml` described as deprecated/archived (0.9.34+deprecated, repo archived Mar 2024 in third-party summaries); `serde_yml` 0.0.13 described as deprecated shim pointing to alternatives (`noyalib`, `serde-saphyr`, `yaml-rust2`) with migration guidance. — [openapps.pro summary](https://openapps.pro/packages/serde-yml), [docs.rs serde_yml](https://docs.rs/serde_yml), [recursiveai article](https://recursiveai.org/oneyaml/articles/serde-yaml-deprecated).

### Inferences
- For **human-authored config** in portable tooling, prefer **TOML via `toml` (current maintained line)** if it meets feature needs; validate `no_std`/WASM behavior for your target matrix.
- For **YAML**, treat as legacy risk: do not introduce new dependencies on deprecated `serde_yaml`; pick a maintained alternative aligned to whether you need Serde typed mapping or low-level YAML access.
- For **JSON interchange** on fully `no_std`/tight memory hosts, `serde_json` is often the wrong default; evaluate `serde-json-core`/`core-json`/`miniserde` against required JSON features (floats, maps, recursion limits, error model).

### Gaps
- Precise `serde_json` current `no_std` story (beyond historical issues) should be re-checked against the exact version you pin; some forks/alternatives are small/community-maintained.

## Binary/self-describing-adjacent vs schema formats (CBOR, MessagePack, etc.)
### Takeaway
- **CBOR**: `ciborium` (Serde) is positioned for embedded/no_std contexts in practice (crates/docs show `no_std`/parsing categories; `ciborium-io`/feature notes indicate `alloc`/`std` feature handling in repo manifests). Good compact self-describing binary option when you want CBOR semantics. — [ciborium on crates.io/lib.rs metadata](https://crates.io/crates/ciborium), [ciborium Cargo.toml](https://github.com/enarx/ciborium/blob/main/ciborium/Cargo.toml), [ciborium-ll](https://lib.rs/crates/ciborium-ll).
- **MessagePack**: `rmp`/`rmpv`/`rmp-serde` stack; `rmp` supports `no_std` (with appropriate features/IO traits) and the ecosystem notes depth limiting in Serde/value layers to reduce stack/DoS risk from deeply nested input (default depth limits mentioned in docs/wiki summaries). — [msgpack-rust README/wiki](https://github.com/3Hren/msgpack-rust), [DeepWiki rmp-serde/rmp](https://deepwiki.com/3Hren/msgpack-rust).
- Other Serde-friendly binary formats mentioned in ecosystem lists include `postcard`, `bincode`, `rkyv` (different tradeoffs: non-self-describing, zero-copy, etc.) covered below.

### Cited Findings
- `ciborium` crate metadata lists categories including `no-std`, `embedded`, `encoding`, `parsing`; repo Cargo shows `serde` used with `default-features = false, features = ["alloc","derive"]` in the main crate and `std` feature toggles `ciborium-io/std`, `serde/std`. — [crates.io page snippet](https://crates.io/crates/ciborium), [GitHub Cargo.toml](https://github.com/enarx/ciborium/blob/main/ciborium/Cargo.toml).
- `rmp` states no_std support and low-level APIs; `rmp-serde` integrates Serde. DeepWiki notes depth limiting (default max depth ~1024) to mitigate stack overflow from malicious nested structures. — [msgpack-rust README](https://github.com/3Hren/msgpack-rust), [DeepWiki](https://deepwiki.com/3Hren/msgpack-rust).

### Inferences
- CBOR/MessagePack are reasonable “compact self-describing” interchange choices in mixed-language fleets if you need more compactness than JSON but not a schema/IDL toolchain; verify deterministic encoding needs separately (canonical CBOR rules require extra care).

### Gaps
- Canonical CBOR deterministic requirements (RFC 8949 canonical/CTAP2-style constraints) are not fully detailed here; treat as a follow-up if content-addressed CBOR is required.

## Non-self-describing / compact Rust-oriented binary: `postcard`, `bincode`
### Takeaway
- **`postcard`**: explicitly `#![no_std]`-focused Serde format (docs describe design goals around `no_std`, resource efficiency). Good default for embedded/portable compact binary when both ends are controlled and you accept non-self-describing/schema-agreed framing. — [postcard docs](https://docs.rs/postcard/1.1.3/postcard).
- **`bincode`**: space-efficient, not self-describing in the usual “field names in stream” sense (schema agreed by types); security posture notes: can be used with untrusted inputs **only if** you enable limits (e.g. bounded configuration) to mitigate allocation/size DoS in documented guidance for recent lines; historically `no_std` support was discussed (issue #265) and support varies by version/line—verify features for the version you use. Also note ecosystem confusion around “bincode 2” RC/history in old threads; prefer current stable guidance from docs.rs/crates.io for your pinned version. — [bincode FAQ/notes on libhunt and crate pages](https://rust.libhunt.com/bincode-alternatives), [bincode 2.0.x crate pages](https://crates.io/crates/bincode-next/2.0.2), [GitHub issue #265](https://github.com/bincode-org/bincode/issues/265).

### Cited Findings
- Postcard: “Postcard is a `#![no_std]` focused serializer and deserializer for Serde…” with goals emphasizing `no_std`, maximal Serde feature support where practical, and resource efficiency. — [postcard docs.rs](https://docs.rs/postcard/1.1.3/postcard).
- Bincode (common guidance summarized): not self-describing; exchange-friendly in byte order assumptions per crate notes? (crate states invariant over byte-order in some descriptions) and recommends limits for untrusted input (`Configuration::with_limit` / bounded config in v2 docs text shown in search snippets). — [bincode alternatives/libhunt](https://rust.libhunt.com/bincode-alternatives), [bincode-next crate page](https://crates.io/crates/bincode-next/2.0.2).

### Inferences
- For **Rust-to-Rust internal** compact messages in `no_std`/WASM cores, `postcard` is often a strong baseline; `bincode` can be considered but validate `no_std` feature support and always set bounds when input is untrusted.

### Gaps
- Exact `bincode` 2.x `no_std` support matrix (alloc requirements, I/O traits) should be confirmed from the pinned crate’s docs/`Cargo.toml`.

## Zero-copy / in-place: `rkyv`
### Takeaway
- `rkyv` enables zero-copy style access to archived data (with archived types) and can be used in `no_std`/`alloc`-constrained setups depending on features; **untrusted input requires validation** (e.g. `bytecheck`) — skipping validation is unsafe in effect. Security advisories in 2026 (RUSTSEC-2026-0233, 0234) affected archive validation in some ranges and were patched in `0.8.17` (and later guidance points to upgrading). Prefer validated access paths for hostile input. — [rkyv FAQ](https://rkyv.org/faq.html), [rkyv docs.rs](https://docs.rs/rkyv), [RUSTSEC-2026-0233](https://rustsec.org/advisories/RUSTSEC-2026-0233.html), [RUSTSEC-2026-0234](https://rustsec.org/advisories/RUSTSEC-2026-0234.html), [crates.io rkyv](https://crates.io/crates/rkyv).

### Cited Findings
- FAQ: `no_std` supported by disabling `std` (and `alloc` can be disabled with tradeoffs); untrusted data should be validated (bytecheck) before unchecked access patterns described as unsafe; rkyv notes endianness/portability considerations and validation cost tradeoffs. — [rkyv.org FAQ](https://rkyv.org/faq.html).
- Docs.rs: feature flags control `std`/`alloc`/validation features (defaults mentioned in docs text); emphasizes trait-oriented design and validation options. — [docs.rs/rkyv](https://docs.rs/rkyv).
- Advisories: crafted archives could cause use-after-free / OOB reads in affected versions; fixed in `>=0.8.17`. Users processing untrusted archives must upgrade. — [RustSec 0233](https://rustsec.org/advisories/RUSTSEC-2026-0233.html), [RustSec 0234](https://rustsec.org/advisories/RUSTSEC-2026-0233.html) (linked from search results).
- Version history notes (e.g. 0.7 release notes) mention `no_std` validation support and endian/bit-width work in that era (historical context). — [rkyv v0.7 release notes](https://github.com/rkyv/rkyv/releases/tag/v0.7.0).

### Inferences
- `rkyv` is attractive for **performance-critical, trusted-or-validated** in-process/archive formats and Rust-heavy systems, but it is **not a drop-in cross-language interchange** like protobuf/JSON and requires disciplined validation + version/upgrade hygiene for untrusted data.

### Gaps
- Current (late 2026) default feature set and MSRV should be confirmed from the exact `rkyv` version you adopt; validation performance/required alloc behavior depends on features.

## Schema/IDL and cross-language: Protobuf (`prost`), FlatBuffers, Cap’n Proto, FlexBuffers
### Takeaway
- **Prost (Protobuf)**: widely used Rust Protobuf implementation; supports `no_std` by disabling default features (`std`, `derive` as applicable) and using `prost-types` without `std` guidance; map fields may need `BTreeMap` configuration in `prost-build` for some `no_std` setups. Strong cross-language ecosystem and schema evolution rules (field numbers, reserved fields) are the main draw; runtime safety depends on implementation + limits (recursion/message size handling is often enforced by higher layers like Tonic/gRPC stacks or application policy). — [prost docs.rs](https://docs.rs/prost/latest/prost), [prost on lib.rs](https://lib.rs/crates/prost).
- **FlatBuffers (Rust)**: official Rust support exists; `no_std` support is nuanced. Community discussions and some crate docs (e.g. `foxglove-flatbuffers`) indicate `no_std` + `alloc` can work with pre-generated code in practice, while pure `no_std` without `alloc` and some builder paths remain problematic in general; open issues discuss limitations. — [FlatBuffers Rust `no_std` discussion](https://github.com/google/flatbuffers/discussions/7089), [issue on no_std without alloc](https://github.com/google/flatbuffers/issues/7784), [foxglove-flatbuffers no_std notes](https://docs.rs/foxglove-flatbuffers).
- **Cap’n Proto (`capnp` crate)**: states `no_std` support and no-alloc support in project feature/readme summaries (capnproto-rust). Good for capability/RPC-oriented designs and zero-copy style reads in some patterns; Rust API differs from Serde derive workflows. — [capnp crate/lib.rs summary](https://lib.rs/crates/capnp), [capnproto-rust repo/features](https://github.com/capnproto/capnproto-rust), [no_std post](https://dwrensha.github.io/capnproto-rust/2020/06/06/no-std-support.html).
- **FlexBuffers**: FlatBuffers’ schemaless sibling; Rust crate exists (`flexbuffers`) but `no_std`/wasm portability details are less consistently documented in top results—treat as needs verification for your targets (and note it is not the same as schema’d FlatBuffers). — [flexbuffers on crates.io](https://crates.io/crates/flexbuffers).

### Cited Findings
- Prost: “compatible with `no_std` crates. To enable `no_std` support, disable the `std` features in `prost` and `prost-types`…” and notes `prost-build` should emit `BTreeMap`s for map fields in some configurations; also discusses accessing file descriptor sets. — [docs.rs/prost](https://docs.rs/prost/latest/prost).
- FlatBuffers: GitHub discussion shows successful experiments in embedded/no_std + alloc contexts in some setups; issue #7784 requests support without `alloc` (not resolved as a general guarantee in that thread context). `foxglove-flatbuffers` docs state `no_std` with `alloc` works for reading with pre-generated code and warns builder/no_alloc limitations. — [discussion #7089](https://github.com/google/flatbuffers/discussions/7089), [issue #7784](https://github.com/google/flatbuffers/issues/7784), [foxglove-flatbuffers docs.rs](https://docs.rs/foxglove-flatbuffers).
- Cap’n Proto: repo lists “no_std support, no-alloc support” among features; runtime crate docs describe modular design and I/O abstractions for no_std environments. — [capnproto-rust README](https://github.com/capnproto/capnproto-rust), [capnp docs.rs](https://docs.rs/capnp), [blog post on no_std](https://dwrensha.github.io/capnproto-rust/2020/06/06/no-std-support.html).

### Inferences
- For **cross-language, schema-evolved APIs** in this fleet, **Protobuf (prost)** is often the most operationally standard choice if you can carry `.proto` + codegen; validate `no_std`/`alloc` behavior per target and enforce message size/recursion limits at service boundaries.
- **Cap’n Proto** is compelling where its model fits (RPC/capabilities, zero-copy reads) and `no_std`/no-alloc claims matter, but requires adopting its schema/tooling and Rust patterns.
- **FlatBuffers/FlexBuffers**: useful for zero-copy reads in some ecosystems; Rust `no_std` portability is less uniformly “turnkey” than Prost/Cap’n Proto claims in some cases—budget integration risk.

### Gaps
- Detailed, current “wasm32-unknown-unknown + no_std” CI-proven matrices for each of these crates are not exhaustively verified here; confirm with `cargo check --target ... --no-default-features` in your dependency graph.

## Targets, `no_std`, WASM (wasm32-unknown-unknown, wasm32-wasip2), streaming, zero-copy (cross-cutting)
### Takeaway
- Rustc notes: `wasm32-unknown-unknown` targets the web-like freestanding target; for minimal feature sets and `no_std`, `wasm32v1-none` can be preferable in some guidance; `std` exists but many OS-dependent APIs are unavailable/panicking. WASI targets (e.g. `wasm32-wasip1`/WASI Preview directions) are different deployment models (capability-based syscalls) often used with runtimes like Wasmtime. — [rustc platform-support wasm32-unknown-unknown](https://doc.rust-lang.org/rustc/platform-support/wasm32-unknown-unknown.html), [“Nine Rules…” WASI](https://towardsdatascience.com/nine-rules-for-running-rust-on-wasm-wasi-550cd14c252a).
- **wasm32-wasip2**: the query mentions “wasm32-wasip2” as a target of interest; current mainstream Rust target naming in docs commonly shown is `wasm32-wasip1` (and evolving WASI preview targets). Treat “wasip2” as an environment/capability-generation goal: verify toolchain target support in your Rust toolchain and runtime (Wasmtime/others) at build time. (No single authoritative rustc page excerpt in search results above explicitly enumerated `wasm32-wasip2` as a stable tier target name in the same way as `wasm32-wasip1`; confirm in rustc book/releases for your compiler.)
- **Streaming decode/encode**: Serde formats vary. `postcard`/many Serde formats can work with streaming IO traits depending on crate design (`serde_json` historically tied to `std::io` patterns in many APIs; `no_std` variants differ). `ciborium`/`rmp` provide low-level streaming-oriented primitives in some forms; `prost` works over byte buffers/streams in gRPC contexts. `rkyv` is archive-oriented (typically whole-buffer/validated regions) rather than incremental event streaming of arbitrary Serde data models in the same way.
- **Zero-copy**: `rkyv` (archived zero-copy access, with validation), Cap’n Proto and FlatBuffers are designed around zero-copy/traversal of encoded buffers (with schema constraints), while Serde JSON/TOML/YAML/CBOR/MessagePack/Postcard/Bincode are generally decode-into-Rust-types or require copying unless a format-specific zero-copy API exists (rare for generic Serde). — [rkyv FAQ/docs](https://rkyv.org/faq.html), [capnproto-rust features](https://github.com/capnproto/capnproto-rust).

### Cited Findings
- wasm32-unknown-unknown: `std` supported in principle but OS-dependent functionality limited; `wasm32v1-none` suggested for minimal `no_std`+core/alloc builds in that guidance; `-Ctarget-cpu=mvp` + `-Zbuild-std` example given for limiting proposals. — [rustc book](https://doc.rust-lang.org/rustc/platform-support/wasm32-unknown-unknown.html).
- `no_std` Rust playbook patterns: check `--no-default-features`, be careful with deps pulling `std`, common replacements (hashbrown, getrandom features, etc.) for wasm. — [Rust no_std playbook (HackMD)](https://hackmd.io/@alxiong/rust-no-std).
- `rkyv` zero-copy requires careful validation for untrusted input; it is not a general cross-language wire format. — [rkyv FAQ](https://rkyv.org/faq.html).

### Inferences
- For a **portable core** intended to run in browser WASM, Workers (V8 isolate constraints differ from native WASI), and wasmtime/WASI: prefer `no_std + alloc` designs, avoid `std` assumptions, and test each target triple separately. “wasm32-wasip2” should be treated as a verification item against your chosen Rust toolchain/runtime version.

### Gaps
- First-hand verification of `wasm32-wasip2` Rust target availability and stability as of 2026 is not captured from the searched snippets; check current rustup targets and Wasmtime/WASI preview support in your toolchain.

## Safety for hostile input (bounds, recursion, allocations, DoS)
### Takeaway
- **General**: any self-describing or complex parser is a DoS surface (depth, sizes, string/array lengths, allocation amplification). Prefer formats/libraries that support **explicit limits** (max bytes, max depth, max elements) and avoid unbounded recursion/allocations on untrusted data.
- **`serde_json` / JSON parsers**: historically recursion and allocation behavior are concerns; `no_std` alternatives vary. Always enforce outer size limits before parsing untrusted JSON.
- **`bincode`**: use bounded configuration for untrusted input (per crate guidance). — [bincode libhunt/crate notes](https://rust.libhunt.com/bincode-alternatives).
- **`rmp-serde`/MessagePack**: depth limiting noted (e.g. default max depth ~1024 in ecosystem docs) to reduce stack overflow risk from deeply nested data. — [DeepWiki rmp-serde](https://deepwiki.com/3Hren/msgpack-rust).
- **`rkyv`**: **do not** treat untrusted archives as safe without validation (`bytecheck` / validated access); past advisories show validation bugs can lead to memory safety issues—upgrade promptly. — [rkyv FAQ](https://rkyv.org/faq.html), [RustSec 0233/0234](https://rustsec.org/advisories/RUSTSEC-2026-0233.html).
- **`postcard`**: `no_std` focused but you must still apply application-level size/depth policy when parsing untrusted input (Serde-driven structures can be abused if limits are not enforced by the wrapper layer). — [postcard docs](https://docs.rs/postcard/1.1.3/postcard).
- **Protobuf (`prost`)**: recursion and message size limits are commonly enforced by RPC frameworks or app code; be explicit about limits for untrusted messages.
- **CBOR**: complexity/indefinite lengths and nesting can be abused; ensure the library/usage enforces limits (implementation-dependent).

### Cited Findings
- Rkyv: unsafe to skip validation on untrusted data; advisories fixed in 0.8.17. — [rkyv.org FAQ](https://rkyv.org/faq.html), [RustSec](https://rustsec.org/advisories/RUSTSEC-2026-0233.html).
- Bincode: hostile input guidance emphasizes enabling size limits in bounded configs. — [rust.libhunt.com/bincode-alternatives](https://rust.libhunt.com/bincode-alternatives).
- rmp-serde/rmpv: maximum depth limit (default 1024) mentioned to prevent stack overflow from malicious nested structures. — [DeepWiki](https://deepwiki.com/3Hren/msgpack-rust).

### Inferences
- For any hostile/untrusted channel: require **(a)** hard byte-size caps, **(b)** nesting/depth caps where applicable, **(c)** element/count caps, and **(d)** format-specific validation (especially rkyv). Prefer formats with well-audited limit knobs and test fuzzing where feasible.

### Gaps
- Quantitative “current best defaults” per crate version should be audited from your dependency tree (some defaults changed over time).

## Schema evolution, tagged enums, compatibility testing, migrations
### Takeaway
- **Serde JSON/TOML/YAML (data-model formats)**: evolution relies on Serde attributes (`#[serde(default)]`, `rename`, `alias`, `tag`/`content` for enums), additive fields, and avoiding breaking semantic changes. Compatibility testing is typically ad hoc/unit tests or snapshot/golden tests unless you add schema tooling.
- **Protobuf**: evolution rules are explicit (stable field numbers, avoid reusing numbers unsafely, use `reserved`, prefer additive changes); best-in-class cross-language story for long-lived schemas.
- **Cap’n Proto**: designed for protocol evolvability (per repo feature list) with its own rules.
- **FlatBuffers**: supports evolution patterns via schema rules (table fields optional by design in many cases) — follow upstream guidance.
- **`rkyv`/`postcard`/`bincode`**: non-self-describing binary formats are **fragile across type/layout changes** unless you version frames manually (length-prefixed version byte + migration layer) or use a stable schema layer; they are easiest for trusted, co-versioned components.
- **Tagged enums**: in Serde, representation (`externally tagged`, `internally tagged`, `adjacently tagged`, `untagged`) has large compatibility and security/ambiguity implications; pick one deliberately and document it (untagged is powerful but can be surprising/hard to evolve safely).

### Cited Findings
- Serde formats ecosystem and attribute-driven evolution are implied by Serde’s design (field renaming, defaults) and format crate behaviors; Protobuf/Cap’n Proto/FlatBuffers list evolvability/canonicalization among features in their project summaries. — [Serde site](https://serde.rs/), [capnproto-rust README](https://github.com/capnproto/capnproto-rust), [prost docs](https://docs.rs/prost/latest/prost).
- `rkyv` is zero-copy/rust-oriented (not primarily a cross-language schema evolution story like Protobuf). — [rkyv docs](https://docs.rs/rkyv).

### Inferences
- For **long-lived, cross-language contracts**, prefer an IDL schema format (**protobuf/capnp/flatbuffers**) with CI checks for breaking changes.
- For **internal Rust configs**, Serde + careful attributes + golden tests is often sufficient; for **internal binary protocols** shared across many binaries, avoid ad-hoc `bincode/postcard` evolution without an explicit versioning envelope.

### Gaps
- No single “compat test harness” recommendation is mandated here; teams should adopt schema linting (buf/protoc plugins, capnp tools) where applicable.

## Canonical JSON, deterministic bytes, and content-addressed hashing
### Takeaway
- **Canonical/deterministic serialization** is required if you hash bytes as content addresses or need byte-stable signatures across implementations. Plain `serde_json` output is **not automatically canonical** under strict rules (key ordering, number formatting, whitespace) unless you enforce a canonical formatter/ruleset.
- In Rust, options include canonical JSON formatters such as `serde_canonical_json` and other crates mentioned in ecosystem searches (e.g. `canon-json` / RFC 8785 JCS implementations referenced in keyword searches); also be aware of Protobuf **canonical JSON mapping** differences from general JSON canonicalization (JCS). — [serde_canonical_json docs](https://docs.rs/serde_canonical_json), [lib.rs keywords serde-json](https://lib.rs/keywords/serde-json), [prost canonical serde crate mention](https://docs.rs/prost-canonical-serde).
- **Content-addressed bytes**: safest pattern is to define a **canonical encoding** (e.g. JCS for JSON documents, or a specified canonical CBOR/protobuf canonical form where defined) and hash those canonical bytes (e.g. SHA-256). Do not hash “whatever serde_json::to_string produced” from arbitrary `HashMap` iteration order in older patterns—use `BTreeMap` or a canonical formatter.
- **Binary formats**: some aim for compactness not canonical uniqueness; if you need stable hashes, prefer a format with a defined canonical form or normalize to a canonical form before hashing.

### Cited Findings
- `serde_canonical_json` provides a canonical JSON formatter for `serde_json` (example shows `CanonicalFormatter`). — [docs.rs/serde_canonical_json](https://docs.rs/serde_canonical_json).
- Community discussions note determinism depends on types/serialization strategy (e.g. map iteration order) and that you may need explicit canonicalization. — [Reddit thread on serde_json determinism](https://www.reddit.com/r/rust/comments/rrizq5/is_serdejson_serialization_deterministic/).
- Ecosystem keywords point to JCS/RFC 8785 related crates (`canon-json`, JSON Canonicalization Scheme implementations) in searches. — [lib.rs #serde-json keywords](https://lib.rs/keywords/serde-json).

### Inferences
- For **content-addressed storage/hashes** in a polyglot fleet, prefer a **normative canonical encoding spec** (JCS for JSON; or define canonical CBOR/protobuf rules) and implement the same rules everywhere. Avoid “format convenience” encodings for address computation.

### Gaps
- Need to pick and pin a specific canonicalization crate/spec per format and add cross-language conformance tests (not enumerated here).

## Practical recommendation (host/machine/platform-agnostic core)
### Takeaway
- **Do not pick a single universal format.** Use **layered formats** aligned to purpose, with a clear “core data model” in Rust and explicit adapters:
  1. **Human-edited config**: **TOML** via the current maintained `toml` + Serde path (validate `no_std`/target needs). Avoid deprecated YAML stacks for new work.
  2. **Cross-language, schema-evolved service contracts / public APIs**: **Protocol Buffers (prost)** as a strong default unless you have a firm reason for Cap’n Proto/FlatBuffers; enforce message size/recursion limits and document evolution rules. Consider **Cap’n Proto** if you need its RPC/capability model and can commit to it.
  3. **Compact internal binary (Rust-centric or tightly controlled peers), `no_std`-friendly**: **`postcard`** is a pragmatic default; use **`ciborium` (CBOR)** if you want a standard compact binary with broader tooling/ecosystem than postcard. Use **`rmp-serde` (MessagePack)** when MessagePack interoperability matters.
  4. **Zero-copy hot paths / large archives (trusted or validated)**: **`rkyv`** only with a clear validation and upgrade strategy (and versioning). **FlatBuffers/Cap’n Proto** for zero-copy cross-language reads where schema/tooling fit.
  5. **Canonical interchange for hashing/signing/content addressing**: define a **canonical form** (e.g. **JCS/RFC 8785 JSON** via a canonical JSON formatter, or an explicitly specified canonical CBOR/protobuf canonicalization rule set) and hash/verify those bytes—not ad-hoc serialized output.
- **Where content-addressed bytes and canonical hashing fit**: they belong at the **contract boundary** (“this artifact’s ID = hash of canonical encoding X v1”). Keep internal ephemeral representations flexible; freeze the canonical encoding + hash algorithm in specs and test vectors.

### Cited Findings
- Serde’s role as framework + multiple format crates (Serde site/docs) supports a layered approach. — [serde.rs](https://serde.rs/).
- Format-specific strengths: postcard `no_std` focus; rkyv zero-copy + validation requirements and security advisories; prost `no_std` guidance and schema ecosystem; ciborium/rmp as compact Serde binaries; toml v0.9 `no_std` direction; YAML deprecations. — See citations in prior sections (postcard docs, rkyv FAQ/RustSec, prost docs.rs, ciborium Cargo/toml blog, msgpack-rust docs, YAML sources).

### Inferences
- A reasonable “default stack” for a new portable Rust core: **`serde` + `postcard`** for internal binaries, **`prost`** for cross-language RPC/schema contracts, **canonical JSON (JCS) or canonical CBOR** only when you need human-readable or JSON-ecosystem canonical hashing, and **`rkyv`** reserved for measured perf hotspots with strict validation/versioning.

### Gaps
- Final choice must be validated against: exact target list (confirm **wasm32-wasip2** toolchain/runtime support), binary size budgets, and whether Cloudflare Workers allow required syscalls/features for any `std`-leaning paths (usually you want `no_std`-compatible code).