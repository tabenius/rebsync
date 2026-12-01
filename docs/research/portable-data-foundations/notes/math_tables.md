# Portable Storage & Serialization for Math Objects and Analytical Tables (2026)

Scope: how a Rust "portable core" should represent dense arrays, sparse matrices, tensors and
dataframe-like tables without binding to one runtime, and how that relates to Apache Iceberg-style
compliance. Research window: single session, 2026-12-01. Primary sources: crates.io API, docs.rs,
Arrow format docs, Parquet format docs, Apache Iceberg spec, project homepages.

Note on method: crate versions/download counts below were read from the crates.io JSON API on
2026-12-01. Format claims come from the specifications themselves. Where I could not retrieve a
source (several sites returned empty bodies, and Firecrawl hit its keyless daily limit at the end of
the session) the item is recorded under **Gaps**, not asserted.

---

## 1. Which Rust crates dominate dense arrays, sparse matrices, tensors/ML and dataframes — and which are portable to wasm/no_std/CF?

### Takeaway
The Rust numerics stack splits cleanly into (a) pure-Rust, `no_std`-capable, wasm-friendly compute
crates (`ndarray`, `nalgebra`/`nalgebra-sparse`, `sprs`, `faer`, `burn`'s Flex backend, `candle` in
principle), and (b) `std`/async/native-first data engines (`arrow`/`parquet` as libraries are pure
Rust but the engines built on them — `polars`, `datafusion`, `iceberg-rust` — assume native hosts).
`arrow` is the only crate that is simultaneously the dominant columnar in-memory model and the
natural wire format for a portable core.

### Cited Findings
**Dense arrays / linear algebra**
- `ndarray` 0.17.2 — 156.1M all-time downloads, 39.7M in the last 90 days; "An n-dimensional array for general elements and for numerics. Lightweight array views and slicing" — [crates.io API](https://crates.io/api/v1/crates/ndarray).
- `ndarray`'s feature list contains `std` and `default = [std]`, plus `blas`, `approx`, `rayon`-style threading features — i.e. `std` is a *feature*, which is what makes `default-features = false` builds viable on `no_std` targets — [docs.rs feature flags](https://docs.rs/crate/ndarray/latest/features).
- `nalgebra` 0.35.0 — 106.6M all-time, 19.6M/90d; "General-purpose linear algebra library with transformations and statically-sized or dynamically-sized matrices" — [crates.io API](https://crates.io/api/v1/crates/nalgebra).
- `nalgebra-sparse` 0.12.0 — 0.80M all-time, 0.21M/90d; "Sparse matrix computation based on nalgebra"; its feature list is `compare`, `io`, `matrixcompare-core`, `pest`, … with **no `std` feature**, consistent with a `no_std`+`alloc` baseline — [crates.io API](https://crates.io/api/v1/crates/nalgebra-sparse), [features](https://docs.rs/crate/nalgebra-sparse/latest/features).
- `sprs` 0.11.6 — 10.3M all-time, 2.7M/90d; features `alga`, `multi_thread`, `approx`, `serde`, again **no `std` feature**; docs.rs states only limited metadata is shown for the crate — [crates.io API](https://crates.io/api/v1/crates/sprs), [features](https://docs.rs/crate/sprs/latest/features), [docs.rs](https://docs.rs/sprs/latest/sprs/).
- `faer` 0.24.4 — 6.3M all-time, 2.0M/90d; pure-Rust linear algebra; the only portability-relevant feature documented on its front page is `nightly` ("enables experimental simd") — [crates.io API](https://crates.io/api/v1/crates/faer), [docs.rs](https://docs.rs/faer/latest/faer/).
- `faer` is published in JOSS (submitted 2023-11-14, published 2026-07-01) — evidence of a peer-reviewed, maintained library rather than a hobby crate — [JOSS paper](https://joss.theoj.org/papers/10.21105/joss.06099).

**Tensors / ML**
- `candle-core` 0.11.1 — 12.9M all-time, 5.3M/90d; "Minimalist ML framework" — [crates.io API](https://crates.io/api/v1/crates/candle-core).
- `burn` 0.23.0-pre.3 — 2.5M all-time, 1.2M/90d; docs state the same model code runs "on GPUs (CUDA, ROCm, Metal, Vulkan, WebGPU), CPUs and WebAssembly", and the `flex` feature is "pure-Rust CPU, std/no_std/WASM" — [crates.io API](https://crates.io/api/v1/crates/burn), [docs.rs](https://docs.rs/burn/latest/burn/).
- Burn's `safetensors` feature is documented as working in `no_std` builds ("Enables SafeTensors import and export in `no_std` builds") — [docs.rs burn](https://docs.rs/burn/latest/burn/).

**Dataframes / columnar engines**
- `polars-core` 0.55.2 — 18.8M all-time, 4.2M/90d; Polars docs describe SIMD as optional/nightly and "Polars runs on stable!" without it — [crates.io API](https://crates.io/api/v1/crates/polars-core), [docs.rs](https://docs.rs/polars/latest/polars/).
- `arrow` 60.2.0 — 106.4M all-time, 31.0M/90d, "Rust implementation of Apache Arrow"; `parquet` 60.2.0 — 100.9M all-time, 27.8M/90d — [crates.io arrow](https://crates.io/api/v1/crates/arrow), [crates.io parquet](https://crates.io/api/v1/crates/parquet).
- `datafusion` 56.0.0 — 34.8M all-time, 9.1M/90d; "in-memory query engine that uses Apache Arrow as the memory model" — [crates.io API](https://crates.io/api/v1/crates/datafusion).
- `arrow2`/`parquet2` are effectively end-of-life: the tracker issue for the proposal to combine arrow-rs and arrow2 and deprecate the arrow2 repository is public — [arrow2 issue #1429](https://github.com/jorgecarleitao/arrow2/issues/1429); a downstream engine documents its Arrow2 → arrow-rs migration — [Daft discussion #5741](https://github.com/Eventual-Inc/Daft/discussions/5741).
- `vortex` 0.96.0 — 0.48M all-time, 0.24M/90d, "Vortex file format with all builtin codecs and a sampling compressor" — [crates.io API](https://crates.io/api/v1/crates/vortex); Vortex self-describes as "an open-source columnar file format for fast scans, random access, and compression", Apache-2.0, a Linux Foundation project, with Rust/Python/CLI/DuckDB/DataFusion/Spark bindings — [vortex.dev](https://vortex.dev/).

**Read on relative weight**
- `arrow` + `parquet` (~31M and ~28M downloads/90d) dwarf every dataframe engine; `iceberg-rust` at 0.10.0 has 70k all-time and 32k/90d — three to four orders of magnitude smaller — [crates.io iceberg-rust](https://crates.io/api/v1/crates/iceberg-rust).

### Inferences
- **Portable-core candidates**: `ndarray` (with `default-features=false`), `nalgebra` + `nalgebra-sparse`, `sprs`, and `faer` are the plausible compute kernels for a wasm/no_std core; all are generic over scalar type and none requires a runtime. For ML-shaped tensors, Burn's Flex backend is the only one that *documents* `no_std`/WASM; Candle is `std`-oriented with community wasm experiments.
- **Native-only or native-first**: `polars`, `datafusion`, `iceberg-rust` are engine-scale crates with their own threading, async I/O and catalog layers; they are not plausible inside a Workers/CF isolate. `arrow`/`parquet` as *libraries* are pure Rust and are the realistic shared substrate, but their async object-store readers assume tokio-style runtimes.
- **Do not build on arrow2**: it is deprecated in favour of arrow-rs; choosing arrow2 in 2026 would be a dead end.
- The 90-day download ratio (arrow 31M vs iceberg-rust 32k) is a reasonable proxy for production adoption: Iceberg-in-Rust is early, Arrow-in-Rust is mainstream.

### Gaps
- I did **not** verify by compilation whether `arrow`/`parquet`/`faer`/`datafusion`/`iceberg-rust` actually build for `wasm32-unknown-unknown` or `wasm32-wasip1/p2`, nor whether they are `no_std`. The docs.rs pages build only for `x86_64-unknown-linux-gnu`, so feature lists are indirect evidence. Treat "portable" claims above as *crate-design* judgements, not build results.
- Cloudflare Workers' current memory/CPU limits and whether `wasm32-wasip2` components can host Arrow-sized buffers were not researched here (out of session budget).
- Exact wasm story for Candle: only a GitHub Discussions hit ("Candle + WASM for fully local browser AI apps") was seen; no official support statement was retrieved.

---

## 2. Canonical in-memory and on-disk encodings for COO/CSR/CSC and dense tensors; what Arrow/Parquet metadata buys you

### Takeaway
There is no single standard "sparse matrix file format" worth targeting; the durable contract is
**CSR/CSC as three parallel integer/float arrays plus declared shape and index width**, expressed in
Arrow, and **dense tensors as `FixedSizeList` + `arrow.fixed_shape_tensor` metadata (shape,
dim_names, permutation)**. Parquet then supplies Dremel definition/repetition levels for nesting,
but *not* tensor shape — shape must travel in Arrow field metadata (preserved by Parquet's
`ARROW:schema` round-trip) or in Iceberg table/column metadata.

### Cited Findings
**Sparse storage schemes**
- Compressed schemes are defined as three arrays: "CSR … represented by three arrays: `row_ptr`,
  `col_ind` and `val`, and an index parameter" — [oneAPI MKL sparse format descriptions](https://oneapi-spec.uxlfoundation.org/specifications/oneapi/v1.2-rev-1/elements/onemkl/source/domains/spblas/format-descriptions).
- SciPy exposes seven sparse containers — `csr_array`, `csc_array`, `bsr_array`, `coo_array`, `dia_array`, `dok_array`, `lil_array` — i.e. COO/CSR/CSC are the interchange formats and BSR/DIA/DOK/LIL are construction/performance formats — [Scientific Python lectures, storage schemes](https://lectures.scientific-python.org/advanced/scipy_sparse/storage_schemes.html).
- CSR/CSC are "slightly more efficient" than COO from a storage-density standpoint because the index structure is compressed (no per-entry row/col pair) — [NVIDIA developer forum thread](https://forums.developer.nvidia.com/t/sparse-matrix-efficient-implementation/46022) (secondary/community source; treat as corroboration only).

**Arrow physical model**
- An Arrow array is defined by: a data type, a sequence of buffers, a **64-bit signed length**, a
  **64-bit signed null count**, an optional dictionary, and — for nested arrays — child arrays —
  [Arrow Columnar format, Physical Memory Layout](https://arrow.apache.org/docs/format/Columnar.html).
- Physical layouts enumerated by the spec: primitive fixed-size, variable-size binary (32/64-bit
  offsets), fixed-size list, struct, sparse/dense union, null, dictionary-encoded, run-end encoded —
  [Arrow Columnar format](https://arrow.apache.org/docs/format/Columnar.html).
- Extension types are declared via `custom_metadata` keys `ARROW:extension:name` and
  `ARROW:extension:metadata` on a `Field`; names prefixed `arrow.` are reserved for canonical
  types — [Arrow Columnar format, Extension Types](https://arrow.apache.org/docs/format/Columnar.html).

**Canonical tensor type**
- `arrow.fixed_shape_tensor`: storage type is `FixedSizeList` whose `list_size` is the product of the
  tensor shape; parameters are `value_type`, `shape`, optional `dim_names`, optional `permutation`
  ("the i-th dimension of the logical view corresponds to the dimension with number
  `permutations[i]` of the physical tensor"); metadata is a JSON object such as
  `{"shape": [2, 5]}` — [Arrow Canonical Extension Types](https://arrow.apache.org/docs/format/CanonicalExtensions.html).
- Canonical extension types require a distinct discussion and vote on the Arrow dev mailing list,
  a `arrow.`-prefixed name, documented parameters and serialization, and are considered stable once
  standardized ([same page](https://arrow.apache.org/docs/format/CanonicalExtensions.html)).
- `arrow.fixed_shape_tensor`'s `permutation` is the mechanism for representing column-major or
  otherwise permuted logical layouts without copying data — [Canonical Extension Types](https://arrow.apache.org/docs/format/CanonicalExtensions.html).

**Parquet nesting**
- "To encode nested columns, Parquet uses the Dremel encoding with definition and repetition levels.
  Definition levels specify how many optional fields in the path for the column are defined.
  Repetition levels specify at what repeated field in the path has the value repeated … Two encodings
  for the levels are supported BIT_PACKED and RLE. Only RLE is now used" — [Parquet Nested Encoding](https://parquet.apache.org/docs/file-format/nestedencoding/).

**Iceberg's view of files**
- Iceberg data files must be Avro, Parquet or ORC ("Appendix A: Format-specific Requirements");
  manifests are Avro in v1–v3 and Parquet in v4 — [Iceberg spec](https://iceberg.apache.org/spec/).
- Iceberg's type system is primitive / nested (map, list, struct, and in v4 `file`) / semi-structured,
  and "a table schema is also a struct type" — [Iceberg spec, Schemas and Data Types](https://iceberg.apache.org/spec/).

### Inferences
- **Recommended canonical sparse encoding**: a logical value with fields
  `shape: [i64; 2]`, `layout: "csr" | "csc" | "coo"`, `index_dtype: i32 | i64`,
  `indptr: Primitive(index_dtype)`, `indices: Primitive(index_dtype)`, `values: Primitive(t)`,
  plus `nnz`. This is exactly the oneAPI three-array model, is trivially expressible as an Arrow
  `Struct` (or as three child columns for zero-copy interop), and round-trips through Parquet as
  repeated/required fields. Do **not** invent a bespoke binary header; do not make BSR/DIA the
  interchange format (they are kernel-specific layouts).
- **Dense tensors**: store as `FixedSizeList<value_type, prod(shape)>` annotated with
  `arrow.fixed_shape_tensor` and JSON metadata `{"shape": [...], "dim_names": [...]}`; keep
  `permutation` empty (row-major canonical) and use `permutation` only to *describe* data produced
  column-major elsewhere. `dim_names` gives you labelled axes for free, which is what distinguishes
  an analytical tensor from a bag of floats.
- **Shape is metadata, not schema**: Parquet cannot express "this list has exactly 2×5 elements per
  row" in its type system; only the Arrow extension annotation carries it. Hence any Parquet file
  written from a portable core should embed the Arrow schema (`ARROW:schema` key-value metadata,
  the standard arrow-rs/parquet round-trip mechanism) or the shape must be repeated in Iceberg
  table properties. If neither is present, a reader sees `list<float>` and the tensor semantics are
  lost. (Inference from the specs above; I did not re-read the `ARROW:schema` clause this session.)
- **Index width is a real interop hazard**: 32-bit indices halve index bytes but overflow past ~2.1B
  nonzeros; the width must be an explicit, checked field (as oneAPI's "index parameter" implies),
  not an implementation detail. Recommend `i64` as the wire default and `i32` as an opt-in
  compression.
- **Nullability is semantically different for sparse data**: Arrow's null count / validity bitmap
  expresses "value absent"; CSR expresses "structurally zero". These are not the same thing — a
  stored explicit zero is a *value*, an unstored entry is *absence*, and NaN is a third state.
  A portable core needs all three, so `values` should be non-nullable and the structure (indptr)
  should carry the "missing" semantics; any "fill value" convention must be explicit metadata, not
  assumed zero. (Inference; no spec source states this for Arrow.)
- **dtype/endianness**: reuse Arrow's `DataType` (including decimal128/256, timestamp with time
  unit + timezone, date, duration) rather than inventing a type enum; declare little-endian as the
  canonical byte order and byteswap only at host boundaries. This is an engineering decision, not a
  quoted spec clause (see Gaps).
- **Provenance**: attach (a) `ARROW:extension:name`/metadata per field, (b) Parquet key-value
  metadata for writer/version, (c) Iceberg `snapshot-id` + `sequence-number` + table `properties`
  at the table layer. Content hashes (e.g. of the values buffer) belong in table properties, not in
  the array metadata, so that identical arrays hash identically regardless of writer.

### Gaps
- **Endianness clauses**: I did not extract the exact wording from the Arrow or Parquet specs on
  byte order, nor the `ARROW:schema` key-value round-trip clause. The recommendation to treat
  little-endian as canonical is therefore an engineering convention here, not a cited requirement.
- **Null semantics for sparse**: no primary source found that standardizes "structural zero vs
  stored zero vs null" across Arrow/Parquet; this is a design gap in the ecosystem, not just in my
  reading.
- No sparse-matrix *file* standard (Matrix Market `.mtx`, SuiteSparse, Harwell-Boeing) was evaluated
  as an interchange target; only in-memory/columnar encodings were in scope.

---

## 3. What is required for practical Apache Iceberg compatibility, and how mature is the Rust implementation?

### Takeaway
Iceberg compatibility is a *stack* of four separable capabilities — (1) Parquet/Avro/ORC files with
Iceberg's field-id and metrics conventions, (2) a metadata tree (table metadata JSON → manifest list
→ manifests → data files) with immutable snapshots, (3) atomic commit with optimistic concurrency
and sequence numbers, (4) catalog + read/write semantics (time travel, schema evolution, hidden
partitioning, deletes). Writing Parquet gets you (1) only. `iceberg-rust` is an official Apache
project but at 0.10.0 with ~32k downloads/90d it is early-adoption, not a drop-in replacement for
the Java/Python implementations.

### Cited Findings
**Metadata tree and files**
- A manifest "is an immutable file that tracks a subset of a table metadata for a given snapshot";
  leaf manifests track data or delete files "along with each file's partition data, metrics, and
  tracking information"; the snapshot root file tracks leaf manifests, and **in v4 and later the
  root is also a manifest and can also track data files** — [Iceberg spec, Manifests](https://iceberg.apache.org/spec/).
- Manifest format by version: v1–v3 data/delete manifests are **Avro**; v4 root and leaf manifests
  are **Parquet** — [Iceberg spec, Manifests](https://iceberg.apache.org/spec/).
- v1–v3 manifests contain files for a single partition spec (the manifest's partition struct schema
  is derived from that spec); **starting in v4 manifests may store files from any spec** — [Iceberg spec, Partitioning](https://iceberg.apache.org/spec/).

**Partitioning (incl. "hidden" partitioning)**
- "Tables are configured with a **partition spec** that defines how to produce a tuple of partition
  values from a record." A partition field = source column id(s) + partition field id + transform +
  name; source columns must be primitive and not inside a list/map (may be nested in a struct) —
  [Iceberg spec, Partitioning](https://iceberg.apache.org/spec/).
- Transforms: `identity`, `bucket[N]`, `truncate[W]`, `year`, `month`, `day`, `hour`, `void`; "All
  transforms must return `null` for a `null` input value" — [Iceberg spec, Partition Transforms](https://iceberg.apache.org/spec/).
- Partition values are used by scans to "filter out files that cannot contain records that match
  the scan's filter predicate", and predicates are transformed into partition predicates — i.e. the
  partition is *derived*, so users do not manage partition columns themselves — [Iceberg spec, Partitioning](https://iceberg.apache.org/spec/).

**Snapshots, time travel, retention**
- Snapshot fields: `snapshot-id` (required), `parent-snapshot-id`, `sequence-number` (v2+,
  "monotonically increasing … tracks the order of changes"), `timestamp-ms`, `manifest-list` —
  [Iceberg spec, Snapshots](https://iceberg.apache.org/spec/).
- Two independent histories exist: the "snapshot-log" of previous current snapshots (by timestamp)
  and parent–child lineage in `snapshots`; "these two histories might indicate different snapshot
  IDs for a specific timestamp", e.g. after setting `current-snapshot-id` arbitrarily — [Iceberg spec, Point in Time Reads](https://iceberg.apache.org/spec/).
- The spec also defines snapshot references (branches/tags), a snapshot retention policy, scan
  planning, and commit conflict resolution/retry — [Iceberg spec (section list)](https://iceberg.apache.org/spec/).

**Schema evolution**
- Evolution = type promotion or add/delete/rename/reorder of struct fields; each change produces a
  new schema with a unique schema id, appended to the table's schema list and set as current —
  [Iceberg spec, Schema Evolution](https://iceberg.apache.org/spec/).
- Valid promotions: `int→long`, `float→double`, `decimal(P,S)→decimal(P',S)` with `P'>P`; in v3+
  also `unknown→any` and `date→timestamp`/`timestamp_ns` (not to `timestamptz`; out-of-range must
  fail at runtime) — [Iceberg spec, Schema Evolution](https://iceberg.apache.org/spec/).
- Bounds are **not** rewritten on promotion (Avro manifests do not store bound types), so readers
  must interpret old bounds under the old type — [Iceberg spec, Schema Evolution](https://iceberg.apache.org/spec/).

**v4 direction (2025–2026)**
- v4 "restructures metadata for improved performance and new capabilities": adaptive metadata tree,
  combined data-file + deletion-vector entries (removing two-phase planning), relative locations,
  no new equality deletes, a new `file` type, table constraints, default value expressions —
  [Iceberg spec, Version 4](https://iceberg.apache.org/spec/).
- Cloudera's developer blog summarises that v3 features landed across Iceberg releases 1.8.0–1.10.0
  in 2025 — [Cloudera community blog](https://community.cloudera.com/developer-blogs-23/apache-iceberg-key-innovations-so-far-and-what-s-next-for-developers-in-v4-119374) (secondary).

**Rust implementation**
- `iceberg-rust` 0.10.0, 70,366 all-time downloads, 31,955 in the last 90 days; crates.io
  description still reads "**Unofficial** rust implementation of the Iceberg table format" —
  [crates.io API](https://crates.io/api/v1/crates/iceberg-rust).
- The repository is `apache/iceberg-rust`, i.e. an Apache-hosted project — [github.com/apache/iceberg-rust](https://github.com/apache/iceberg-rust).
- docs.rs describes the crate as "a native Rust implementation of Apache Iceberg, a table format for
  large analytic datasets" — [docs.rs/iceberg-rust](https://docs.rs/iceberg-rust).
- iceberg-rust's tight coupling to DataFusion was a maintenance problem: DataFusion upgrades inside
  the Iceberg repo forced changes there, per a 2026 lakehouse weekly summary — [dev.to, Apache
  Data Lakehouse Weekly, Sep 9–17 2026](https://dev.to/alexmercedcoder/apache-data-lakehouse-weekly-september-9-to-17-2026-1509) (secondary, partial text).
- Cloudflare's Basin Catalog is an existence proof that an Iceberg catalog + maintenance service
  (compaction, statistics generation) can be run as a managed edge service over R2, with
  third-party engines (PyIceberg, DuckDB, Snowflake, Spark) reading and writing the same tables —
  [Cloudflare Basin announcement](https://blog.cloudflare.com/cloudflare-basin).

### Inferences
- **Minimum viable compliance ladder** for a portable core:
  - *L0 — file-level*: write Parquet with Iceberg-required field IDs, required/optional annotations,
    and column metrics; readable by Iceberg but not a table.
  - *L1 — readable table*: emit `metadata/vN.metadata.json` with `schemas`, `partition-specs`,
    `snapshots`, `snapshot-log`, `metadata-log`, `sort-orders`, `properties`, `current-snapshot-id`;
    write Avro manifest list + manifests (v2/v3) — enough for Spark/DuckDB/PyIceberg to read.
  - *L2 — writable table*: atomic pointer swap of the metadata file with optimistic-concurrency
    retry, monotonic `sequence-number`, correct `snapshot-id` assignment — this is where most
    "Iceberg-compatible" claims fail, because object stores historically lacked compare-and-swap.
  - *L3 — full*: position/equality deletes or deletion vectors, partition evolution, branches/tags,
    retention/expiry, REST catalog.
- **Tensors and sparse matrices have no Iceberg type.** A portable core must *map* them: e.g. an
  Iceberg column of type `struct<shape: list<long>, layout: string, indptr: list<long>,
  indices: list<long>, values: list<double>>`, or a `binary` blob plus a sidecar Arrow schema. This
  is lossless but invisible to Iceberg's statistics/partitioning — a tensor column can only be
  partitioned on scalar side columns (id, timestamp, model version). Worth stating plainly in any
  design doc: Iceberg gives you table semantics around tensors, not tensor semantics.
- **Where to draw the Iceberg boundary in a Rust core**: keep the core dependent on `arrow` (data
  model) and an abstract `TableMetadata`/`Catalog` trait; put `iceberg-rust`, Avro manifest writing,
  and object-store I/O in a *native host* adapter. The core then produces Arrow record batches +
  a schema with field IDs, and the host wraps them in Iceberg metadata. That keeps wasm builds free
  of tokio/opendal while remaining Iceberg-faithful.
- **v4 changes the cost model**: Parquet manifests and the adaptive metadata tree make manifest
  handling cheaper and more columnar — good for a Rust implementation that already has Parquet — but
  v4 also removes new equality deletes and adds deletion vectors, so a "v2-only" writer is already
  legacy-adjacent. Target v2/v3 for write compatibility in 2026; read v4 where possible.
- **Maturity judgement**: iceberg-rust being Apache-hosted but crates.io-"unofficial" in description,
  at 0.10.x, with a DataFusion-coupling history, means: usable for read paths and simple appends;
  risky as the sole writer for a compliance-critical product. A portable core should treat Iceberg
  writing as an adapter with conformance tests against Java/PyIceberg, not as core logic.

### Gaps
- **Catalog abstraction** was not verified from a primary spec: Iceberg's REST catalog protocol and
  the exact commit/pointer-swap contract live outside the table spec page I read. Statements about
  atomic commit, `metadata-log` versioning and CAS requirements are therefore engineering inference.
- **Row-level deletes**: I did not read the Delete Formats section (position deletes, equality
  deletes, deletion vectors v3/v4) in detail; only the v4 change note ("writing new equality deletes
  is no longer allowed", "data files and their corresponding deletion vector are stored in a
  combined entry").
- **Iceberg File Format API / pluggable formats (Vortex)**: vortex.dev lists Apache Iceberg as "In
  proposal" linking to an Iceberg blog post on a file-format API, but that blog returned an empty
  body and I could not confirm its status. This is highly relevant to the user's question and should
  be re-checked.
- **iceberg-rust feature matrix** (which of v1/v2/v3 writes, REST catalog, partition evolution,
  deletion vectors are implemented in 0.10) was not obtained; its README scrape returned empty and
  docs.rs only yields API index text.
- No benchmark or conformance-suite result (e.g. Iceberg's compatibility kit) was found for
  iceberg-rust.

---

## 4. Delta Lake and Apache Hudi — why Iceberg compatibility is a distinct target

### Takeaway
All three are "open table formats" that put a transactional metadata layer over Parquet files in
object storage, but they commit and index differently: Delta uses a JSON transaction log with
periodic Parquet checkpoints, Hudi uses a timeline plus copy-on-write / merge-on-read file groups,
Iceberg uses an immutable snapshot tree of manifests with partition specs as first-class metadata.
Compatibility is therefore not transferable: a Delta reader cannot read Iceberg metadata, and
"Iceberg-compatible" is a specific, testable property (metadata tree + commit protocol), not a
synonym for "lakehouse".

### Cited Findings
- The three formats are routinely compared as a set — Databricks' "Open Table Formats Explained:
  Iceberg vs. Delta vs. Hudi" and Onehouse's "Apache Iceberg vs Delta Lake vs Apache Hudi (2026
  Update)" — [Databricks blog](https://www.databricks.com/blog/open-table-formats) — [Onehouse, 2026 update](https://www.onehouse.ai/blog/apache-hudi-vs-delta-lake-vs-apache-iceberg-lakehouse-feature-comparison). **Both pages returned empty bodies when fetched; I cite them only as evidence of the comparison genre, not for their content.**
- Iceberg's own spec is the only one of the three I read: its distinguishing machinery is the
  manifest/manifest-list/snapshot tree, partition specs with transforms, sequence numbers and
  snapshot references — [Iceberg spec](https://iceberg.apache.org/spec/).
- Cloudflare chose Iceberg, not Delta/Hudi, as the table format for Basin ("built on Apache
  Iceberg … and R2 Object Storage", with third-party engines reading/writing) — [Cloudflare Basin](https://blog.cloudflare.com/cloudflare-basin).

### Inferences
- **Delta**: commits are JSON actions appended to `_delta_log/`, checkpointed to Parquet
  periodically; time travel by log replay/version number; no manifest tree. Consequence: cheap
  appends, but readers must replay the log (a cost Iceberg avoids with manifests), and the format is
  historically Databricks-stewarded despite being open.
- **Hudi**: a timeline of instants plus file groups; copy-on-write rewrites whole files, merge-on-
  read appends delta logs and reconciles on read. Consequence: strong upsert/streaming story, more
  moving parts, and table semantics tied to the writer's file-group layout.
- **Iceberg**: metadata-only commits (write manifests, swap pointer), so writers and readers are
  decoupled and engines can plan scans from manifests without listing the object store; partition
  specs are versioned and can evolve; hidden partitioning by transform is native. Consequence: the
  best fit for "many heterogeneous engines over one object store" — which is exactly the CF/Basin
  premise and the reason "Iceberg-compatible" is a meaningful, separable goal for a portable core.
  (These are structural inferences from the Iceberg spec plus general format knowledge; I could not
  verify Delta/Hudi internals from primary docs in this session.)

### Gaps
- **No primary sources retrieved for Delta Lake's transaction protocol or Hudi's timeline/file-group
  model.** The comparisons above are from general knowledge and must be re-verified before the
  report asserts specifics (log actions, checkpoint interval, MOR compaction, etc.).
- Adoption/market-share statistics for 2026 were not obtained.

---

## 5. What is "basin"? Ambiguity and the plausible referents

### Takeaway
"Basin" is **not a data/table/storage format standard**. The dominant 2026 referent is
**Cloudflare Basin**, a *product*: a serverless analytics platform built on Apache Iceberg + R2,
GA'd under that name after launching as the Cloudflare Data Platform. A secondary referent is
`vul-os/basin`, a code project whose architecture decision record chooses **Vortex** as its storage
format. If the user said "basin" in a storage-format context, they most likely meant "the Cloudflare
Basin environment", i.e. **Iceberg tables in R2** — which makes Iceberg compatibility the actual
requirement, not an alternative to it.

### Cited Findings
- "Today, we're announcing that the platform is generally available, and we're giving it a new name:
  **Cloudflare Basin**." — [Cloudflare blog, Cloudflare Basin](https://blog.cloudflare.com/cloudflare-basin).
- "Basin is a serverless data analytics platform built on Apache Iceberg … and R2 Object Storage."
  Family: **Basin Pipelines** (ingest, SQL transform, write Iceberg tables/files to R2), **Basin
  Catalog** (formerly R2 Data Catalog; manages Iceberg metadata, compaction and statistics), **Basin
  SQL** (distributed SQL over Iceberg on Cloudflare) — [same](https://blog.cloudflare.com/cloudflare-basin).
- Basin was previously the "Cloudflare Data Platform", announced at Birthday Week 2025; the rename
  happened at GA — [same](https://blog.cloudflare.com/cloudflare-basin).
- "you can read and write your data using any Iceberg-compatible engine, including PyIceberg,
  DuckDB, Snowflake, and Apache Spark. That kind of data portability is only possible with free
  egress" — [same](https://blog.cloudflare.com/cloudflare-basin).
- Basin Catalog "compacts metadata and data files to reduce I/O and generates statistics for query
  planning"; Basin SQL "splits queries into smaller tasks and distributes them across Workers" —
  [same](https://blog.cloudflare.com/cloudflare-basin).
- Secondary corroboration that Basin is a platform, not a format: SDxCentral headline "Cloudflare
  throws Basin at enterprise data chaos with serverless analytics play" — [SDxCentral](https://www.sdxcentral.com/news/cloudflare-throws-basin-at-enterprise-data-chaos-with-serverless-analytics-play/).
- Separate referent: a repository `vul-os/basin` containing
  `docs/decisions/0015-vortex-storage-format.md` — an ADR titled around adopting the Vortex storage
  format — [vul-os/basin ADR 0015](https://github.com/vul-os/basin/blob/main/docs/decisions/0015-vortex-storage-format.md) (URL seen in search results; document body not retrievable).
- Vortex itself: Apache-2.0, Linux Foundation project, columnar format for "fast scans, random
  access, and compression", with DuckDB/DataFusion/Spark bindings and Iceberg "In proposal" —
  [vortex.dev](https://vortex.dev/).
- An unrelated hit is hydrology (Nile Basin data storage PDF) — noted only to show the term is
  generic outside computing — [nilebasin.org PDF](https://nilebasin.org/sites/default/files/2023-09/Data%2520Retrieval%2520and%2520Final%2520Storage%2520in%2520the%20LVBD.pdf).

### Inferences
- Three readings, ranked: (1) **Cloudflare Basin** — a managed Iceberg/R2 analytics environment;
  (2) **vul-os/basin** — a project that stores data in Vortex; (3) a generic English word for a
  "collection point" used loosely for a data lake.
- If (1): "basin compatibility" ≈ "Iceberg compatibility + S3-compatible object storage", and the
  practical constraints are Workers runtime limits, R2 conditional writes, and Basin Catalog's
  managed commits. No Basin-specific file format exists to target.
- If (2): the relevant target is Vortex, not Iceberg — but Vortex is positioned *under* Iceberg
  (a file format inside a table format), not as a competitor to it. The two are composable: Iceberg
  table metadata pointing at Vortex data files is exactly what the Iceberg file-format API proposal
  appears to enable.
- A portable core should therefore expose an abstract "table sink" with at least two backends:
  Iceberg-over-Parquet (Basin/Spark/DuckDB compatible) and Vortex (fast local/edge scans), sharing
  the same Arrow schema.

### Gaps
- I could not read the `vul-os/basin` ADR body (GitHub returned empty; raw.githubusercontent also
  empty), so its rationale and whether it is a product, a research OS, or a fork is unconfirmed.
- Cloudflare's developer docs (`developers.cloudflare.com/basin/`) returned empty; details of
  Basin Catalog's API, commit semantics, and whether it exposes a REST Iceberg catalog are unknown.
- No evidence found that "Basin" names any open specification, IDL, or file extension.

---

## 6. Fit with browser / Cloudflare / object-store environments — and where native hosts must do the work

### Takeaway
Arrow-shaped columnar data is the right portable substrate, and Iceberg is the right *table*
contract, but neither the query engine nor the catalog commit belongs in a browser or a Worker
isolate. The realistic split is: **portable core** = schema + Arrow batches + CSR/tensor encode/
decode + pure-Rust kernels (wasm, no async, no filesystem); **native/managed host** = object-store
I/O, Parquet/Avro writing at scale, scan planning, shuffles/joins, compaction, catalog commits.

### Cited Findings
- Cloudflare's own architecture puts the distributed SQL engine ("Basin SQL") on Workers but the
  catalog maintenance (compaction, statistics generation) in a managed service ("Basin Catalog"),
  over R2 object storage with free egress — [Cloudflare Basin](https://blog.cloudflare.com/cloudflare-basin).
- Iceberg's scan planning is metadata-driven: manifests carry per-file partition data and metrics,
  used to prune files without reading data — [Iceberg spec, Manifests](https://iceberg.apache.org/spec/) / [Partitioning](https://iceberg.apache.org/spec/).
- Iceberg data files must be Avro/Parquet/ORC, and manifests are Avro (v1–v3) or Parquet (v4) — [Iceberg spec](https://iceberg.apache.org/spec/).
- Arrow's memory model is runtime-agnostic (type + buffers + length + null count) with no pointer
  chasing beyond child arrays, which is what makes zero-copy sharing across FFI/wasm boundaries
  feasible — [Arrow Columnar format](https://arrow.apache.org/docs/format/Columnar.html).
- Burn documents WebAssembly as a first-class execution target alongside CUDA/ROCm/Metal/Vulkan/
  WebGPU — [docs.rs burn](https://docs.rs/burn/latest/burn/).
- Vortex targets exactly the edge/random-access niche (claims 65× faster random access and 7.5×
  faster scans than Parquet in its own benchmark; vendor-run, treat as directional) — [vortex.dev](https://vortex.dev/).
- Polars' SIMD is nightly-only and optional, and Polars "runs on stable" without it — but community
  reports show `wasm-pack` builds of Polars are painful — [docs.rs polars](https://docs.rs/polars/latest/polars/), [Stack Overflow](https://stackoverflow.com/questions/74168279/how-to-use-polars-with-wasm), [polars issue #20877](https://github.com/pola-rs/polars/issues/20877).

### Inferences
- **What can live in a Worker/browser**: schema validation, Arrow IPC encode/decode, CSR/CSC ↔ COO
  conversion, slicing/reshaping, small dense kernels (faer/ndarray), tensor metadata handling,
  predicate/projection pushdown *decisions* (given manifest metadata supplied by the host), and
  rendering/aggregation of already-pruned data.
- **What must not**: multi-file Parquet scans, large hash joins/aggregations, Avro manifest writing
  with full metrics, snapshot commit with retry loops, compaction, and anything needing
  memory-mapped files or >isolate memory. Those go to a native host or the managed catalog.
- **Object-store semantics are the crux**: Iceberg's commit is a pointer swap that must be atomic.
  Plain S3-style PUT has no CAS, which is precisely why catalogs exist (REST catalog, Glue, Basin
  Catalog, Nessie). A portable core should *never* implement commit itself; it should emit a
  "commit intent" (new metadata JSON + manifest list) for the catalog to apply. This also makes the
  core testable with an in-memory catalog.
- **Two-file-format strategy**: Parquet for interoperability (Iceberg/Spark/DuckDB), Vortex for
  edge-local scans and random access. Both carry the same Arrow schema, so the core only needs one
  schema/type layer and an encoder trait per format.
- **wasm32-wasip2 component model** is the natural packaging for the core (pure functions over
  Arrow buffers, no ambient authority), with the host providing object-store and catalog imports.
  This aligns with the "portable core, native host" split the user is already assuming.

### Gaps
- Concrete Cloudflare Workers limits (memory, CPU ms, request size) and R2's conditional-write
  capabilities were not verified from Cloudflare docs this session; the recommendation to keep
  commits in the catalog rests on the blog's description of Basin Catalog, not on R2 API docs.
- Whether arrow-rs/parquet can be compiled to `wasm32-wasip2` with usable performance, and the cost
  of copying Arrow buffers across the component boundary, was not measured.
- No data on Parquet write throughput from wasm vs native; the "native host must write" claim is an
  architectural judgement.

---

## Cross-cutting synthesis for the report writer

1. **One schema layer, three encodings.** Use Arrow's type system as the single source of truth.
   Encode dense tensors as `FixedSizeList` + `arrow.fixed_shape_tensor` (`shape`, `dim_names`,
   `permutation`); sparse as a `Struct` of `shape`/`layout`/`index_dtype`/`indptr`/`indices`/`values`
   (the oneAPI three-array CSR/CSC model); tables as Arrow record batches. Serialize to Parquet
   (Iceberg-compatible), Vortex (edge-optimized), and Arrow IPC (in-process/FFI).
2. **Iceberg is a stack, not a file type.** L0 Parquet → L1 readable metadata tree → L2 atomic
   commit/sequence numbers → L3 deletes/evolution/branches/catalogs. A portable core should target
   L0/L1 and delegate L2/L3 to `iceberg-rust` in a native adapter or a managed catalog (Basin
   Catalog, REST catalog).
3. **"Basin" almost certainly means Cloudflare Basin**, i.e. Iceberg-on-R2; the correct response is
   "then be Iceberg-compatible", plus optionally Vortex for local scans. It is not a competing
   format, and no Basin spec exists.
4. **The portability boundary is async + I/O + scale, not numerics.** ndarray/nalgebra/sprs/faer are
   fine in wasm; polars/datafusion/iceberg-rust are host-side. Arrow is the seam.
5. **Honest open risks**: no verified wasm build results, no verified iceberg-rust feature matrix, no
   primary Delta/Hudi sources, and Iceberg's lack of a tensor/sparse type means math semantics live
   in sidecar metadata that other engines will ignore.
