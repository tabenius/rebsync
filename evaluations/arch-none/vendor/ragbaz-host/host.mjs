// ragbaz:host@0.1.0 for JavaScript hosts (browsers, Node, edge workers),
// for components transpiled by jco. Map the imports with
//   jco transpile c.wasm --map 'ragbaz:host/*=./host.mjs#*'
//
// jco imports are synchronous, so asynchronous backends (fetch, R2, KV,
// IndexedDB) are reported unavailable here. Use jco's JSPI async mode or a
// host-side queue for those. A missing capability is reported, never faked.

export class HostError extends Error {
  constructor(tag, message) {
    super(`${tag}: ${message}`);
    // jco lowers `payload` as the `host-error` variant of an import's result.
    this.payload = { tag, val: message };
  }
}

const unavailable = (what) =>
  new HostError("unavailable", `this JavaScript host provides no ${what}`);

/// A host whose object store is the given Map (in memory unless the caller
/// persists it). `durable` must only be true when the Map is durably backed.
export function createHost({ store = new Map(), durable = false } = {}) {
  const meta = (key, bytes) => ({ key, size: BigInt(bytes.length) });
  const random = globalThis.crypto?.getRandomValues?.bind(globalThis.crypto);
  return {
    types: {},
    capabilities: {
      query: () => ({
        entropy: Boolean(random),
        wallClock: true,
        monotonicClock: typeof performance !== "undefined",
        objectStore: true,
        http: false,
        identity: false,
      }),
    },
    entropy: {
      secureBytes(len) {
        if (!random) throw unavailable("entropy");
        if (len < 1 || len > 4096) throw new HostError("invalid", "len must be 1..=4096");
        return random(new Uint8Array(len));
      },
    },
    clock: {
      nowMs: () => BigInt(Date.now()),
      monotonicNs() {
        if (typeof performance === "undefined") throw unavailable("monotonic clock");
        return BigInt(Math.floor(performance.now() * 1e6));
      },
    },
    objectStore: {
      capabilities: () => ({
        atomicCreateIfAbsent: true,
        rangeReads: true,
        durablePublication: durable,
      }),
      put(key, data) {
        const bytes = Uint8Array.from(data);
        store.set(key, bytes);
        return meta(key, bytes);
      },
      putIfAbsent(key, data) {
        const existing = store.get(key);
        if (existing) return [false, meta(key, existing)];
        const bytes = Uint8Array.from(data);
        store.set(key, bytes);
        return [true, meta(key, bytes)];
      },
      get: (key) => store.get(key)?.slice(),
      getRange(key, start, end) {
        const bytes = store.get(key);
        if (!bytes) return undefined;
        const len = BigInt(bytes.length);
        if (start >= end || start >= len) {
          throw new HostError("invalid", `range ${start}..${end} outside ${len} bytes`);
        }
        return bytes.slice(Number(start), Number(end < len ? end : len));
      },
      head(key) {
        const bytes = store.get(key);
        return bytes ? meta(key, bytes) : undefined;
      },
      listPrefix(prefix, limit) {
        const keys = [...store.keys()].filter((k) => k.startsWith(prefix)).sort();
        return (limit ? keys.slice(0, limit) : keys).map((k) => meta(k, store.get(k)));
      },
      delete: (key) => store.delete(key),
    },
    http: {
      fetch() {
        throw unavailable("synchronous http");
      },
    },
    identity: {
      machineId() {
        throw unavailable("machine identity");
      },
    },
  };
}

const host = createHost();
export const { types, capabilities, entropy, clock, objectStore, http, identity } = host;
