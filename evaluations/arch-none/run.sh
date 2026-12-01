#!/usr/bin/env bash
# Build rebsync-core as an arch-none component and run it on two hosts:
#   - wasmtime, composed with the null host (NULL_HOST=path/to/null-host.wasm)
#   - Node, transpiled by jco (JCO=path/to/jco) with the vendored JS host
# Needs: rust target wasm32-unknown-unknown, wasm-tools, and optionally
# wac + wasmtime and node + jco. OUT defaults to a temporary directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$(mktemp -d)}
cd "$here"
python3 - <<'PY'
import hashlib, json
lock = json.load(open("VENDOR.lock.json"))
for f in lock["files"]:
    got = hashlib.sha256(open(f["path"], "rb").read()).hexdigest()
    assert got == f["sha256"], f"{f['path']} differs from ragbaz-unit-core {lock['commit'][:7]}"
PY
cargo build --locked --release --target wasm32-unknown-unknown --target-dir "$out/target"
wasm-tools component new "$out/target/wasm32-unknown-unknown/release/rbq_arch_none.wasm" -o "$out/pilot.wasm"
wasm-tools validate "$out/pilot.wasm"
# Arch-none: nothing but ragbaz:host may be imported (no WASI, no JS glue).
if wasm-tools component wit "$out/pilot.wasm" | grep -E '^\s*import ' | grep -v ' ragbaz:host/'; then
  echo "pilot imports something other than ragbaz:host" >&2
  exit 1
fi
if [ -n "${NULL_HOST:-}" ]; then
  wac plug "$out/pilot.wasm" --plug "$NULL_HOST" -o "$out/pilot-null.wasm"
  got=$(wasmtime run --invoke 'cas-roundtrip("0123456789abcdef0123456789abcdef", [104, 105])' "$out/pilot-null.wasm")
  [[ $got == 'err("storage unavailable: null host provides no object store")' ]] || { echo "null host: $got" >&2; exit 1; }
  got=$(wasmtime run --invoke 'nonce()' "$out/pilot-null.wasm")
  [[ $got == err\(\"no\ entropy:* ]] || { echo "null host nonce: $got" >&2; exit 1; }
  echo "pilot refuses honestly under wasmtime + null host"
fi
if [ -n "${JCO:-}" ]; then
  "$JCO" transpile "$out/pilot.wasm" --name pilot -o "$out/js" \
    --map "ragbaz:host/*=$here/vendor/ragbaz-host/host.mjs#*" >/dev/null
  node tests/pilot.mjs "$out/js/pilot.js"
fi
