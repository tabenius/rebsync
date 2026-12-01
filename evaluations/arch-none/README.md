# Arch-none pilot

`rebsync-core` built for `wasm32-unknown-unknown` as a component whose only
imports are `ragbaz:host` (owned by ragbaz-unit-core): no WASI, no JS glue.
One artifact, several hosts:

| host | how | result |
|---|---|---|
| wasmtime | `wac plug` with the null host | every capability call refuses: `unavailable` |
| Node, browser, edge worker | `jco transpile --map 'ragbaz:host/*=…/host.mjs#*'` | CAS round trip and entropy work |

`HostStore` adapts the imported object store to `ObjectStorage`; getrandom's
custom backend routes to `ragbaz:host/entropy` and fails without it, never
falling back. `wit/deps/ragbaz-host/host.wit` and `vendor/ragbaz-host/host.mjs`
are pinned copies; `VENDOR.lock.json` names the commit and their hashes, and
`run.sh` refuses drifted copies.

```sh
OUT=/tmp/arch-none NULL_HOST=null-host.wasm JCO=node_modules/.bin/jco ./run.sh
```
