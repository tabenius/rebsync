# Portable Data Foundations: Cross-platform storage/persistence abstractions (as of 2026)

## Scope and method
This note surveys primitives and semantics across: **Cloudflare Workers KV / R2 / D1 / Durable Objects (DO)**, **Redis**, **MinIO/S3-compatible object storage**, **browser** (localStorage, IndexedDB, OPFS, Cache Storage), **WASI Preview 2 filesystem**, **container filesystems**, **Android storage**, and **native filesystems**. It aims to identify the **smallest set of computer-science-fundamental interfaces** implementable per-platform while preserving the same portable core semantics, with **honest capability mapping and explicit refusal** where equivalence cannot be honored.

Primary sources consulted (via web search/snippets/pages fetched): Cloudflare Developer Docs (KV, R2, D1, DO/Storage API), MDN Web Docs (Web Storage/localStorage, IndexedDB, Storage API/quotas, File System API/OPFS, Cache Storage), Apache `object_store` docs (docs.rs/crates.io), WASI filesystem WIT/docs (wasi:filesystem preview2 pages), and related ecosystem notes. (Some upstream pages returned partial/JS-heavy HTML in fetches; findings below are the best-faith synthesis of those sources and cited snippets.)

---

## 1) Key Question: What primitives are truly common across these platforms?

### 1.1 A pragmatic “common core” (lowest common denominator)
Across the surveyed systems, the most defensible **portable core** primitives are:

- **Byte/blob object get/put/delete by key/path-like name** (immutable-value overwrite semantics at the API level in most object stores; some KV stores allow overwrite).
- **Existence/metadata read** (at minimum: size/length and last-modified where available; ETag/version-ish identity where available).
- **Range/read-by-byte-offset+length** (common in object stores and file APIs; partial support varies).
- **Listing/enumeration by prefix/directory-like scope** (key prefixes for object/KV-like stores; directory iteration for filesystems/OPFS). Ordering is **not universally guaranteed** except by convention in some cases (see §2).
- **Streaming reads/writes for large payloads** (object bodies, file handles/streams). Streaming is the only practical way to avoid buffering huge objects in memory.

Everything else (atomic CAS, multi-key transactions, strong global consistency guarantees, native “directory” semantics, rich query/index, TTL, POSIX locking, etc.) is **platform-dependent** and should be treated as **optional capabilities** that require explicit negotiation or refusal.

### 1.2 Mapping by platform (summary)

#### Cloudflare Workers KV (KV)
- Model: **eventually consistent**, globally cached key–value; central store + edge cache. Writes propagate (often up to ~60s for global visibility in practice across locations; read-your-own-write behavior depends on POP/cache specifics described in docs/blogs). ([developers.cloudflare.com](https://developers.cloudflare.com/kv/concepts/how-kv-works/), [developers.cloudflare.com](https://developers.cloudflare.com/kv/reference/faq))
- Primitives (typical API): `get(key, {type/cacheTtl})`, `put(key, value, {expiration, expirationTtl, metadata})`, `delete(key)`, `list({prefix, limit, cursor})`. Values can be string/stream/arraybuffer depending on API shape. ([developers.cloudflare.com](https://developers.cloudflare.com/kv/api/read-key-value-pairs/) in snippets)
- Limits/notes (from snippets/docs pages): large values supported in practice per product limits (historically 25 MiB class in some docs contexts in older eras; check current limits) but KV is optimized for **many reads, infrequent writes per key**, high read throughput via cache; not for frequent hot-key writes or strong-consistency transactional needs. ([developers.cloudflare.com](https://developers.cloudflare.com/workers/platform/storage-options/), [developers.cloudflare.com](https://developers.cloudflare.com/kv/concepts/how-kv-works/))

#### Cloudflare R2 (S3-compatible object storage)
- Model: **strongly consistent** for reads/writes/deletes/listing/metadata operations in the documented sense (read-after-write, delete visibility, list reflects point-in-time state) with noted exceptions (IAM propagation eventual in some cases, cached custom-domain behavior, etc.). Conditional writes (e.g., `If-None-Match` / `If-Match` style semantics in S3 API) are evaluated atomically at commit in documented behavior; concurrent conditional create can allow only one success. ([developers.cloudflare.com](https://developers.cloudflare.com/r2/reference/consistency))
- Primitives: object put/get/delete/list (prefix/delimiter patterns), range reads, multipart upload for large objects, conditional operations, metadata, storage classes. S3-compatible API surface; Workers binding API provides `put/get/head/delete/list` style operations. ([developers.cloudflare.com](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/), [developers.cloudflare.com](https://developers.cloudflare.com/r2/how-r2-works/))
- Limits/callouts (snippets): object/key constraints exist (e.g., max object size very large in practice per docs, single PUT limits historically 5 GiB in some contexts, key length limits, same-key write rate guidance such as ~1 write/sec per key in some community summaries cited from docs—treat as platform rule to enforce/refuse high-frequency same-key overwrites), listing pagination via `truncated/cursor`. ([developers.cloudflare.com](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/))

#### Cloudflare D1 (serverless SQLite)
- Model: relational SQL (SQLite) on Workers platform; **not** an object/blob KV primitive in the same way—better for structured/indexed data. Consistency/replication features exist (read replication / sessions concepts in docs) but the core is SQL transactions/batches within D1 constraints. ([developers.cloudflare.com](https://developers.cloudflare.com/d1/))
- Primitives (relevant to “storage abstractions” thinking): SQL queries/batches (`batch()` for atomic multi-statement execution in practice), prepared statements; size/result limits (e.g., DB size limits, query result limits mentioned in docs snippets). Not a drop-in key/value object store replacement; useful as a metadata/index/coordination store alongside object storage. ([developers.cloudflare.com](https://developers.cloudflare.com/d1/platform/limits))
- Takeaway: for a portable core, D1 is **not** the same primitive class as KV/object FS; it is an optional **structured/transactional index** backend.

#### Cloudflare Durable Objects (DO)
- Model: single-actor–like instances with **strongly consistent, transactional storage** scoped to the object (and global uniqueness/routing). Two storage backends historically discussed: KV-backed (legacy) and **SQLite-backed** (recommended for new work); SQLite backend exposes SQL + (sync/async) KV-style APIs and PITR in docs. Storage is private per object instance. ([developers.cloudflare.com](https://developers.cloudflare.com/durable-objects/concepts/what-are-durable-objects/), [developers.cloudflare.com](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/))
- Primitives: transactional key–value operations (`get/put/delete/list` patterns) and/or SQL (SQLite backend). Strong consistency within the object; throughput/serialization is single-threaded/cooperative per object (design guidance warns against global singleton hot spots). ([developers.cloudflare.com](https://developers.cloudflare.com/durable-objects/best-practices/rules-of-durable-objects/))
- Takeaway: excellent for **coordination + small authoritative state** with strong consistency; not a general global blob store and has per-object limits/design constraints.

#### Redis (reference model)
- Common primitives (conceptually): key–value `GET/SET/DEL`, optional TTL/expiry, atomic ops (INCR etc.), hashes/lists/sets/streams depending on data model, Lua/EVAL transactions/scripts for atomic multi-step logic, pub/sub and streams for messaging (orthogonal). Persistence modes (RDB/AOF) affect durability guarantees. Consistency is typically **strong within a single node/primary** in standard deployments; clustering/replication introduce trade-offs (eventual/async replication behavior depends on config). (General knowledge + common docs patterns; cite Redis docs conceptually in design docs—specific 2026 page text not fetched here, so treat as well-known baseline.)
- For a portable “KV+TTL+atomic ops” core, Redis is a strong exemplar of **in-memory-first with optional persistence** and **scripted/atomic multi-op** patterns.

#### MinIO / S3-compatible object storage
- Model: S3 API semantics (object store). Consistency semantics vary by implementation/version historically (AWS S3 became strong read-after-write for new objects in many cases over time; MinIO targets S3 compatibility). Practically: **object CRUD, range GET, multipart upload, listing with prefixes/delimiters and continuation tokens**, conditional headers in many implementations. Atomicity is typically per-object put/delete; no multi-object transactions in standard S3 API.
- Takeaway: aligns closely with **R2/S3 primitive class** (object blob store). Portable core should assume **eventual-listing surprises only if implementation says so**, but design for **stronger-than-nothing object overwrite/read-after-write** as commonly expected; still **no cross-object transactions**.

#### Browser: localStorage, IndexedDB, OPFS, Cache Storage (MDN)
- **localStorage (Web Storage)**: synchronous key–value of strings, scoped by origin, simple `getItem/setItem/removeItem/clear`, persisted across sessions in general but subject to quota/eviction and user/UA policies. Small/simple data; not suitable for large binary blobs or high-performance structured queries. ([developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage), [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/Web_Storage_API))
- **IndexedDB**: transactional, object-store database in browser (indexed queries), asynchronous API, can store structured data and binaries (Blobs/Files) depending on usage; good for structured client-side persistence; transactions and cursors, schema/versioning. Quota/eviction governed by Storage API/quotas. ([developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/IndexedDB_API))
- **OPFS (Origin Private File System, via File System API)**: origin-private virtual file system, optimized for performance; supports file/directory handles, async APIs on main thread and **sync access handles in dedicated Workers** for efficient random/read-write patterns (useful for SQLite-in-browser style engines). Not user-visible like normal FS; persistence tied to origin storage quotas/eviction policies. ([developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/File_System_API/Origin_private_file_system), [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/FileSystemFileHandle/createSyncAccessHandle))
- **Cache Storage (Cache API)**: stores `Request/Response` pairs (HTTP-cache-like in API shape but **script-controlled**, not governed by HTTP freshness in the same way), used heavily with Service Workers for offline/caching strategies; origin-scoped, quota/eviction applies. Not a general arbitrary key→bytes store with arbitrary keys beyond request semantics in practice (keys are Requests/URLs in that model). ([developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/Cache), [developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/CacheStorage))

#### WASI Preview 2 filesystem (`wasi:filesystem`)
- Capability-based: access via **preopened directory descriptors** (`wasi:filesystem/preopens`) and `wasi:filesystem/types` (descriptors, streams). Paths are Unicode strings in the API model; operations are relative to descriptors (sandboxed). Provides file read/write (including stream/read-write-at patterns), directory listing/creation/removal/stat/symlink-related operations depending on version/interface details. Concurrency/atomicity: “atomic rename” is **not universally guaranteed** across all hosts/filesystems in a portable way in general POSIX terms; many operations are per-call and host-dependent. WASI Preview 2 emphasizes capabilities and explicit imports (no ambient FS). ([wasi.dev/wasi:filesystem](https://wasi.dev/wasi:filesystem), [GitHub WASI filesystem wit](https://github.com/WebAssembly/wasi-filesystem/blob/main/wit/types.wit), [wasmCloud/WASI notes](https://wasmcloud.com/docs/wash/developer-guide/language-support/rust/filesystem))
- Key point: a component without filesystem imports/capabilities has **no FS access**; hosts grant only specific preopens.

#### Container filesystems
- Typically a **POSIX-like filesystem** layered on container image + writable layer (overlayfs, etc.) with host volume mounts possible. Semantics: close to native Linux FS for mounted volumes (durability depends on underlying storage driver/volume), but **ephemeral by default** unless volumes/persistent volumes are used; atomicity/rename behavior follows underlying FS. Permissions and userspace semantics matter (UID mapping). Not a single API but the OS filesystem contract.

#### Android storage
- Multiple layers: **internal app storage** (private), **external/shared storage** (scoped storage rules evolve), **MediaStore**, and file APIs; also key-value via `SharedPreferences`/DataStore (preferences) and databases (Room/SQLite). Semantics: app-private files behave like app sandboxes; shared storage has permission/scoping constraints (SAF, MediaStore) affecting listing/atomic replace patterns. Strongly platform-policy-driven (not just API).

#### Native filesystems
- OS-specific (ext4/XFS/APFS/NTFS/etc.): rich POSIX/Win32 semantics, directories, hard/symlink behavior varies, atomic rename guarantees depend on FS and same-filesystem constraints, locking/flocking/advisory locks vary, durability requires fsync in many cases. This is the “most expressive” baseline but **not portable** across all targets (especially browsers, some sandboxes).

---

## 2) Key Question: Where do semantics diverge (and how should a portable contract refuse rather than fake equivalence)?

### 2.1 Consistency
- **Strong/global (immediate visibility) in documented cases**: R2 operations (reads/writes/deletes/list/metadata) are described as strongly consistent globally (with stated exceptions like IAM eventual propagation and custom-domain cache effects). ([developers.cloudflare.com](https://developers.cloudflare.com/r2/reference/consistency))  
  Durable Objects (SQLite/KV storage within a single object): strongly consistent and transactional within the object’s storage scope. ([developers.cloudflare.com](https://developers.cloudflare.com/durable-objects/concepts/what-are-durable-objects/))
- **Eventually consistent / cached**: Cloudflare KV is explicitly eventually consistent (edge cache + central store; changes may take up to ~60s to be visible in other locations; negative lookups cached). ([developers.cloudflare.com](https://developers.cloudflare.com/kv/concepts/how-kv-works/), [developers.cloudflare.com](https://developers.cloudflare.com/kv/reference/faq))  
  Browser Cache Storage behavior is script-managed; “freshness” is not HTTP-header-driven in the same automatic way—practical consistency is whatever the app writes/deletes (and eviction can remove entries). ([developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/Cache))
- **Local/transactional**: IndexedDB transactions provide transactional semantics within a DB; cross-origin/cross-tab visibility follows browser rules. OPFS operations are origin-scoped with browser persistence/eviction policies.

**Portable contract guidance:** expose a capability flag like `consistency: "strong_per_key_read_after_write" | "eventual_global" | "strong_within_actor"` etc., and **refuse** APIs that imply global strong read-after-write when backend is KV (or require the caller to opt into “best effort / cached”). Do **not** pretend KV is linearizable globally.

### 2.2 Object/value size limits and key/path limits
- R2: very large object support in general, but has API limits (multipart/single PUT constraints in older guidance; key length limits). KV: value size limits and key constraints (product limits). DO: per-object storage limits (e.g., 10 GB class mentioned in DO docs). Browsers: per-origin quotas (Storage API) and eviction (LRU/pressure-based) behavior varies. WASI/filesystems: host/filesystem limits.  
**Refuse or validate early:** if a put exceeds backend max size, return a typed capability error (not a silent truncation).

### 2.3 Transactional scope
- **Multi-key / multi-object transactions**: generally **not available** in KV, R2, S3-compatible object stores, browser Cache Storage, OPFS as a generic “cross-file atomic transaction” API in the same way as DB transactions (OPFS gives file handles/sync access patterns but not a universal multi-file ACID txn API).  
- **Single-object/conditional writes**: R2 supports conditional operations (atomic evaluation at commit for certain cases). ([developers.cloudflare.com](https://developers.cloudflare.com/r2/reference/consistency))  
- **Strong local transactions**: IndexedDB transactions; D1 SQL transactions/batches; DO SQLite transactions.  
**Portable contract:** offer an optional `Transaction` capability only where supported; otherwise **refuse** atomic multi-key commit. Provide best-effort patterns only as explicit non-atomic helpers.

### 2.4 Compare-and-swap (CAS) / conditional updates
- R2: conditional writes (e.g., `If-Match`/`If-None-Match` semantics) documented as atomic at commit in described cases. ([developers.cloudflare.com](https://developers.cloudflare.com/r2/reference/consistency))  
- KV: no general CAS primitive in the basic API surface described (updates are last-write-wins in effect at the API level; design around versions/metadata carefully).  
- DO: can implement CAS in application logic using transactional storage (SQLite/KV transactional APIs).  
**Refuse** a universal CAS call on backends without it; expose as optional capability (e.g., `conditionalPut(etag/precondition)`).

### 2.5 Listing order, prefix semantics, directory notions
- Object stores (R2/S3, MinIO): listing by prefix; results typically ordered lexicographically by key in S3 API conventions (common), pagination via tokens/cursors, delimiter for “directory-like” grouping.  
- KV: `list` by prefix with cursor/pagination (order not guaranteed to be meaningful beyond implementation? often lexicographic in practice but portable code should not rely unless documented; Cloudflare KV list docs describe prefix/cursor—check current docs for ordering guarantees).  
- Filesystems/WASI/OPFS/native: hierarchical directories, entry iteration; ordering is filesystem-dependent (often not guaranteed).  
**Portable contract:** treat listing as “enumeration of keys/names under a prefix/scope” with **unspecified order** unless capability says `ordered_lexicographic_by_key`. “Directories” are a **filesystem concept**—for object stores model as key prefixes (no real directories). Refuse directory-only semantics on pure object stores if the caller assumes POSIX mkdir semantics beyond key naming.

### 2.6 Atomicity
- Single object put/delete: typically atomic at the object level in object stores.  
- Multi-key changes: not atomic across keys in KV/R2/most object stores.  
- File writes: atomicity depends on API (write-then-rename patterns on POSIX filesystems can be atomic if same FS; WASI/native behavior varies). OPFS provides file handles; atomic rename/move availability depends on API support.  
**Refuse** “atomic batch write” unless backend provides it.

### 2.7 Locks
- Few managed web/object backends provide general distributed locks as a primitive (DO can coordinate via single-actor serialization; Redis has Redlock patterns but with caveats). Most object stores/KV have no lock primitive.  
**Portable core should not assume locks**; provide optional coordination primitive only on DO/Redis-like backends or require external lock service.

### 2.8 TTL (time-to-live / expiration)
- KV: supports expiration/TTL on put (per-key). ([developers.cloudflare.com](https://developers.cloudflare.com/kv/api/read-key-value-pairs/) context)  
- R2: object lifecycle rules exist (separate from per-put TTL in the same way?) — lifecycle is typically policy-based, not the same as per-key ephemeral TTL semantics in KV.  
- Redis: first-class TTL/EXPIRE.  
- Browsers: no universal TTL on IndexedDB/OPFS/localStorage except app logic; Cache entries can be managed by app.  
**Expose TTL as optional capability** (`supports_ttl_per_key`); on backends without it, **refuse** `put(..., ttl=...)` or require caller to implement logical expiry (and document staleness risks).

### 2.9 Durability
- R2/KV/DO/D1 (Cloudflare managed): durability is a service guarantee per product docs (with replication/architecture details).  
- Redis: depends on persistence config (RDB snapshots, AOF).  
- Browser storage: best-effort, subject to eviction under storage pressure and user actions (and private modes can be ephemeral). OPFS/IndexedDB are “persistent storage” in Storage API terms but can still be evicted in extreme cases unless persisted/permissioned in some browsers; MDN Storage quotas/eviction docs describe criteria. ([developer.mozilla.org](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria))  
- WASI/native/container: depends on host filesystem and mount/disk durability.  
**Portable contract:** never promise absolute durability; expose `durability` hints/capabilities and **refuse** to claim “durable” on ephemeral browser contexts if the app requires it (or require explicit persistence request where API exists).

### 2.10 Directory notions and permissions
- True directories/permissions: native FS, container FS, WASI (descriptor-based, capability-scoped), OPFS has directories/handles. Object stores and KV have **no real directories/permissions model** beyond keys and access credentials/policies.  
**Refuse** POSIX permission bits/chown on non-FS backends; map “directory” to prefix/grouping only where appropriate, or refuse directory APIs.

### 2.11 Offline behavior
- Browser/local: works offline (localStorage/IndexedDB/OPFS/Cache) subject to quota.  
- Cloud services (KV/R2/D1/DO/Redis remote/MinIO remote): require network/connectivity; edge caches (KV) can serve cached reads in some cases but writes/consistency depend on connectivity and architecture.  
**Portable contract:** mark `offline_capable` capability; for remote-only backends, operations fail fast when offline (or queue only if explicitly designed).

---

## 3) Key Question: Which Rust crates help? What are their platform limits?

### 3.1 `object_store` (Apache Arrow / arrow-rs-object-store)
- Purpose: uniform async API (`ObjectStore` trait, `ObjectStoreExt`) for object/blob storage and local files; implementations/backends include **Memory, LocalFileSystem (fs feature), S3 (aws), Azure (azure), GCS (gcp), HTTP/WebDAV (http)**, plus custom. ([docs.rs/object_store](https://docs.rs/object_store/latest/object_store), [crates.io/object_store](https://crates.io/crates/object_store))
- Key points (from docs/search snippets):
  - Designed for “same binary/code runs in multiple clouds/local test envs” via config. Supports operations like put/get/list/delete, range reads (`get_ranges`), multipart upload traits, conditional/advanced features depending on backend/version.
  - **WASM targets**: `wasm32-unknown-unknown` support exists but **cloud features (`aws`, `azure`, `gcp`, `http`) are not supported** in that target in the stated docs; for `wasm32-wasip1` you can avoid bundling `reqwest` by using `*-base` features and supplying your own HTTP connector/crypto provider (e.g., `aws-base` + custom HTTP). ([docs.rs/object_store](https://docs.rs/object_store/latest/object_store), [crates.io/object_store](https://crates.io/crates/object_store))
  - Feature flags are modular (cloud-base, reqwest/rustls/native-tls, crypto providers). Local FS via `fs` (default in some setups) / `LocalFileSystem`.
- Platform limits (practical): best fit for **S3/R2/MinIO/GCS/Azure/local file blob** semantics (prefix listing, object CRUD, ranges). **Not** a KV-with-TTL API, **not** a transactional DB API, **not** Cloudflare KV/DO/D1 native bindings. Cloudflare R2 is S3-compatible so often usable via S3 backend configuration (check endpoint/auth specifics), but **Cloudflare Workers KV/DO are different models** (not S3). 

### 3.2 SQLite-related: `rusqlite`, `libsql` (and DO SQLite)
- `rusqlite`: native SQLite bindings (good for native/container/desktop). Not directly for browser/WASM except via special builds; not for Cloudflare DO’s hosted SQLite API except outside Workers runtime.
- `libsql`/Turso-style clients: remote SQLite/libsql protocol clients; can be used from various environments depending on transport, but adds network/service dependency.
- Cloudflare DO SQLite is accessed via Workers runtime APIs (`ctx.storage.sql`), not via these crates in Workers; in portable Rust-for-WASM targeting Workers you use bindings provided by the Workers runtime, not `rusqlite` directly.

### 3.3 Embedded KV/DB crates: `redb`, `sled`, `heed` (LMDB bindings), etc.
- `redb`, `sled`, `heed`: embedded key–value/transactional stores (native). Useful for **native/desktop/server** local persistence or inside containers with a writable volume. **Not directly portable to browsers** (no direct FS in same way) and **not usable inside Cloudflare Workers/DO sandbox** except as pure in-memory (non-persistent) if compiled, which is rarely useful. WASI: possible only if backed by a WASI filesystem preopen and the crate supports that environment (varies).

### 3.4 Redis clients: `redis` (redis-rs)
- `redis` crate: Rust client for Redis (TCP/TLS). Works on native and in environments with network sockets; in **Cloudflare Workers** direct TCP to arbitrary Redis is constrained by platform networking model (Hyperdrive is Cloudflare’s product to connect Workers to existing Postgres/MySQL over TCP in a managed way; Redis over arbitrary TCP from Workers is generally not the same path) — so platform limits matter. In **browsers** not applicable. In **WASM/WASI** depends on socket support.

### 3.5 AWS SDK S3: `aws-sdk-s3`
- Full S3 client (Rust). Good for MinIO/S3/R2 (S3-compatible) from native/containers/WASI-with-sockets in some cases, but heavier than `object_store`. Also subject to network/TLS and platform socket availability.

### 3.6 Cloudflare Workers crates
- `workers` (and related crates like `worker-kv`, `worker` DO APIs): provide bindings to KV, R2, D1, DO, Durable Object storage APIs inside the Workers runtime. These are **platform-specific** (Cloudflare). Not portable outside Workers without adapters.

### 3.7 Browser/WASM storage crates
- For **IndexedDB** in Rust/WASM: crates like `idb`, `indexed_db_futures`, `gloo-storage` (for localStorage/sessionStorage abstractions), `web-sys` bindings. Limits: browser-only, async APIs, quota/eviction, origin scoping. OPFS access from WASM typically goes through JS bindings (`web-sys` File System Access API) or helper crates; sync access handles are only in dedicated Workers context.
- `gloo-storage`: simple localStorage/sessionStorage wrappers (strings). Limited to Web Storage semantics.

### 3.8 WASI Preview 2 crates
- `wasi`/`wit-bindgen` generated bindings for `wasi:filesystem`, `wasi:sockets`, etc., and runtimes like `wasmtime` provide host implementations. Portable within WASI component model **only when the host grants capabilities** (preopens). Limits: no ambient access, path/FS semantics depend on host mapping.

### 3.9 “Virtual FS” style abstractions
- Crates like `virtual-fs` (wasmer ecosystem) provide in-memory or layered virtual filesystems for WASM runtimes; useful for sandboxing or tests, but persistence is explicit (you choose backing store). Not a universal cross-platform persistence layer by itself—more of a composition tool.

**Summary table (crates → best fit):**
- Object blobs (S3/R2/MinIO/local/GCS/Azure): `object_store` (preferred unified API), or `aws-sdk-s3` for full S3 surface.
- Local embedded KV (native): `redb`/`heed`/`sled` (pick by durability/transactions needs).
- SQL local: `rusqlite`.
- Redis: `redis`.
- Cloudflare Workers: `workers` + KV/R2/D1/DO bindings (native to platform).
- Browser: `idb`/`indexed_db_futures` (IndexedDB), `gloo-storage` (localStorage), `web-sys` for OPFS/Cache (with care).
- WASI P2 components: generated `wit-bindgen` bindings to `wasi:filesystem` (capability-gated).

---

## 4) Key Question: How should secrets/capabilities be represented across platforms without leaking tokens into models or WIT calls?

Principles (honest, minimal leakage):
- **Never pass raw secrets/tokens as data through portable WIT interfaces or into model prompts/logs.** Treat credentials as **host/capability material**, not business data.
- **Capability-based representation (preferred):**
  - **WASI/Component Model:** grant access via **capabilities/handles** (preopened directories for FS, configured outbound HTTP/policy handles, or host-provided resource handles). The component receives a handle/capability, not the secret string. (Aligns with WASI Preview 2 design: no ambient authority; imports/capabilities are explicit.) ([systemshardening.com](https://www.systemshardening.com/articles/wasm/wasi-preview-2-capabilities))
  - **Cloudflare Workers:** bindings are injected by the platform/runtime configuration (KV/R2/D1/DO bindings, secrets via Wrangler/env bindings). Code uses bound objects; secrets should be stored as Worker Secrets and accessed only in runtime env, never echoed to models.
  - **Browsers:** no cross-origin secret sharing to arbitrary pages; use origin isolation, secure cookies (HttpOnly) managed by browser, and WebAuthn/credential APIs where appropriate. For app-level tokens, keep them in memory/storage carefully and avoid exposing to untrusted model contexts.
- **Object storage / S3-compatible:** represent access as a **resolved client/connector configured out-of-band** (env vars, instance roles, IRSA, Workload Identity, or host-injected config). In Rust `object_store`, configuration can come from environment or explicit builders—secrets must come from secure config channels, not from portable API payloads. For R2, prefer Workers bindings or presigned flows designed so the client does not need long-lived secret material in untrusted code paths.
- **Redis/DB connections:** connection strings with passwords should be provided via secure secret stores (Vault, cloud secret managers, k8s secrets) and materialized only in the runtime host; portable core should accept an **opaque connection handle/capability** or be initialized by host glue.
- **For “models” (LLM/agents):** treat all secrets as **non-exfiltratable** by policy: redaction in logs, no inclusion in tool args/results sent to models, and use short-lived/scoped tokens. If a tool must act on behalf of a user, use **delegated tokens** with minimal scope and short TTL, issued by a trusted broker (not generated from model output).
- **Refusal rule:** if a design requires passing raw secrets through a portable WIT/interface meant for untrusted/core logic, **refuse** and move credential handling to the host/adapter layer.

---

## 5) Key Question: What does a compatibility matrix look like for a portable core Host trait plus native/WASI/browser/CF adapters?

Below is a **capability-oriented matrix** (honest). “✅” means generally available with normal caveats; “⚠️” means partial/conditional; “❌” means not available / must refuse in portable core; “Refuse” means the portable API must error explicitly rather than emulate.

### 5.1 Proposed minimal portable core (example surface)
A small CS-fundamental surface (illustrative):
- `get(key) -> bytes?` (or stream)
- `put(key, bytes|stream, opts?)` (opts may include `content_type`, but not secrets)
- `delete(key)`
- `list(prefix, cursor?, limit?) -> {keys/page, cursor?}`
- Optional caps: `range_get`, `conditional_put/cas`, `ttl_put`, `atomic_batch`, `transactions`, `locks`, `directories`, `rename_atomic`

### 5.2 Matrix (conceptual)

| Capability / Backend | Native FS | Container FS (vol mounted) | WASI Preview 2 FS (preopen) | OPFS (browser) | IndexedDB (browser) | Cache Storage (browser) | localStorage (browser) | CF KV | CF R2 (S3-like) | CF D1 | CF DO (SQLite/KV) | Redis | MinIO/S3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| get/put/delete (byte blob by key/name) | ✅ (files) | ✅ | ✅ (files/objs via descriptors) | ✅ (files) | ⚠️ (object stores; not “paths” natively) | ⚠️ (Request/Response model; awkward for arbitrary bytes) | ⚠️ (strings only, small) | ✅ | ✅ (objects) | ❌ (SQL) | ⚠️ (KV API) / ✅ via SQL blobs | ✅ | ✅ |
| list by prefix | ⚠️ (dir scan; lexical not guaranteed) | ⚠️ | ⚠️ (dir iteration) | ⚠️ (dir iteration) | ⚠️ (cursor/index patterns) | ❌ (not prefix-list of arbitrary keys) | ❌ | ✅ (prefix+cursor) | ✅ (prefix/delimiter+cursor) | ❌ | ⚠️ (KV list) | ⚠️ (SCAN by pattern, expensive semantics differ) | ✅ |
| range read | ✅ | ✅ | ⚠️ (depends on API/support) | ⚠️ (file handle APIs) | ⚠️ (manual slicing) | ❌ (typical) | ❌ | ❌/⚠️ (not a core byte-range object API like S3 in all forms) | ✅ | ❌ | ⚠️ | ⚠️ (GETRANGE for strings) | ✅ |
| append/log | ⚠️ (open+seek/write; not atomic log primitive) | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ❌ | ❌ | ❌ | ⚠️ (multipart/compose patterns, not simple append) | ⚠️ (SQL append rows) | ⚠️ (app-level) | ⚠️ (streams/lists, different model) | ⚠️ (compose/multipart patterns) |
| CAS / conditional put | ⚠️ (flock+read+write patterns, not portable atomic CAS) | ⚠️ | ❌/⚠️ | ❌ | ⚠️ (txn logic) | ❌ | ❌ | ❌ | ✅ (conditional headers) | ⚠️ (txn) | ✅ (txn/app logic) | ✅ (WATCH/MULTI or Lua, or SET NX/XX variants) | ⚠️/✅ (depends on impl/headers) |
| multi-key transactions | ⚠️ (FS atomicity limited) | ⚠️ | ❌ | ❌ | ✅ (IDB txns) | ❌ | ❌ | ❌ | ❌ | ✅ (SQL txns/batches) | ✅ (within object) | ⚠️ (MULTI limited; Lua/scripts atomic) | ❌ |
| distributed locks | ⚠️ (flock/local only) | ⚠️ (local) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ⚠️ (actor serialization helps, not general locks) | ⚠️ (Redlock etc., caveats) | ❌ |
| TTL per key | ❌ (app-level) | ❌ | ❌ | ❌ | ❌ (app-level) | ❌ | ❌ | ✅ | ❌ (lifecycle different) | ❌ | ⚠️ (app-level) | ✅ | ❌ (lifecycle policies differ) |
| strong consistency (global read-after-write) | ✅ (local) | ⚠️ (depends on volume) | ⚠️ (host-dependent) | ⚠️ (origin-local, but eviction/quota effects) | ⚠️ (origin-local txn semantics) | ⚠️ (app-managed) | ⚠️ (sync but quota/eviction) | ❌ (eventual) | ✅ (documented) | ⚠️ (depends on replication/session mode) | ✅ (within object) | ⚠️ (single-primary strong; cluster/replica nuances) | ⚠️ (impl-dependent; often strong in modern setups) |
| streaming large objects | ✅ | ✅ | ✅ (streams) | ⚠️ (streams/handles) | ⚠️ (Blobs/streams) | ✅ (Response bodies) | ❌ | ⚠️ (value streaming in some APIs) | ✅ | ❌ | ⚠️ | ⚠️ | ✅ |
| directories / hierarchical | ✅ | ✅ | ✅ | ✅ | ❌ (stores) | ❌ | ❌ | ❌ (key prefixes only) | ❌ (prefixes only) | ❌ | ❌ | ❌ | ❌ |
| offline capable | ✅ | ⚠️ (if local) | ⚠️ (if local preopen) | ✅ | ✅ | ✅ | ✅ | ❌ (remote) | ❌ | ❌ | ❌ | ❌ (remote typical) | ❌ |

**How to read this:** any cell marked ❌ means the portable core must **refuse** operations that require it (return a clear `UnsupportedCapability`/`NotImplementedForBackend` error) unless a higher-level adapter explicitly provides emulation with documented weaker semantics. ⚠️ means “possible only with constraints”—require feature detection and explicit opt-in.

### 5.3 Adapter responsibilities (host trait design notes)
- Define a **core trait** with only the safest common ops (`get/put/delete/list` as byte/object operations, async, streaming-friendly). Keep semantics minimal: “eventual or stronger? unknown unless capability says strong; ordering unspecified unless stated.”
- Use **capability queries** (e.g., `fn caps(&self) -> Caps { ... }`) so callers can branch or refuse early.
- Provide **optional extension traits**: `RangeGet`, `ConditionalPut`, `Ttl`, `Txn`, `DirOps`, etc. Adapters implement only what they can honor.
- **Emulation policy:** only emulate when semantics are strictly weaker or equal in effect *and* documented (e.g., local cache in front of remote read). Never emulate strong consistency, atomic multi-key txn, or locks silently.
- **Secrets/capabilities:** pass opaque handles/config from host to adapter at construction time (no secrets in portable API calls). For Workers, adapters wrap platform bindings; for WASI, adapters are constructed only if host grants relevant capabilities.
- **Error taxonomy:** include `UnsupportedCapability`, `PreconditionFailed` (CAS), `Conflict`, `QuotaExceeded`, `NotFound`, `PermissionDenied`, `ConsistencyModelViolationRisk` (e.g., attempted linearizable read on KV) — prefer explicit refusal errors.

---

## 6) Concrete “refuse rather than fake” examples
- Calling `atomic_batch_put(keys...)` on KV/R2/S3: **refuse** (`UnsupportedCapability: atomic_multi_key`).
- Calling `put(key, val, ttl=60s)` on R2/IndexedDB/OPFS: **refuse** unless adapter provides app-level expiry helper that is explicitly documented as non-authoritative (better: refuse).
- Calling `get()` expecting global read-after-write immediately after `put()` in a different region on KV: **refuse** the strong-consistency guarantee; API may return value but metadata/capability must say `eventual_global`.
- Calling POSIX-style `chmod`/permission APIs on object stores: **refuse**.
- On browser contexts with no persistence guarantee needed? still warn/refuse “durable” claims if Storage API eviction can remove data under pressure (capability should say `best_effort_persistence`).

---

## 7) Key sources (primary/authoritative)
- Cloudflare KV: How KV works, FAQ, storage options, blog posts on architecture/consistency. (developers.cloudflare.com / blog.cloudflare.com)
- Cloudflare R2: Consistency model, Workers API reference, How R2 works. (developers.cloudflare.com)
- Cloudflare D1: Limits/FAQ and docs. (developers.cloudflare.com)
- Cloudflare Durable Objects: What are DO, Storage API (SQLite/KV), rules/best practices. (developers.cloudflare.com)
- MDN: Web Storage (`localStorage`), IndexedDB API, Storage API & quotas/eviction, File System API / OPFS (`createSyncAccessHandle`, Origin Private File System). (developer.mozilla.org)
- MDN: Cache Storage / Cache API. (developer.mozilla.org)
- Apache `object_store` (Rust): docs.rs and crates.io pages (features, backends, WASM notes). (docs.rs, crates.io)
- WASI filesystem: wasi.dev page, WIT in WebAssembly/wasi-filesystem, ecosystem writeups (wasmCloud, systemshardening). (wasi.dev, GitHub, wasmcloud.com)

---

## Gaps / cautions
- Some Cloudflare pages are JS-rendered in practice; snippets were used where full text fetch was incomplete (especially some R2/Workers API detail pages). Verify exact current limits (object sizes, KV value limits, rate guidance) against live docs before hard-coding.
- Redis and MinIO/S3 “exact 2026 default semantics” can vary by deployment/version; this note gives the common baseline and emphasizes capability negotiation.
- Browser eviction/persistence behavior is UA-specific and policy-driven; treat as best-effort unless a site has obtained persistent storage via Storage Manager APIs where supported (not exhaustively verified here).

**Bottom line:** design the portable core around a **capability-minimal object/blob + listing + streaming** model, make **consistency/txn/TTL/CAS/locks/directories** explicit optional capabilities, and **refuse** any operation whose semantics cannot be honored on a backend—prefer clear errors over subtle divergence.