import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const module = await import(pathToFileURL(process.argv[2]).href);
const api = module.streamVerification ?? module["ragbaz:preservation/stream-verification@0.1.0"];
assert.ok(api?.start, "missing generated component interface");
const data = new Uint8Array(200017).fill(42);
const sha256 = createHash("sha256").update(data).digest("hex");
// Intentionally beyond JS Number's exact range; WIT u64 maps to bigint.
const request = { grant: "a".repeat(32), offset: (1n << 63n) + 17n, length: BigInt(data.length) };
const report = { ...request, sha256 };
const dispose = v => { if (typeof v[Symbol.dispose] === "function") v[Symbol.dispose](); };
for (const stride of [333, 131072, data.length]) {
  const v = api.start(request, sha256);
  try {
    v.accept({ tag: "begin", val: request });
    for (let i=0; i<data.length; i+=stride)
      v.accept({ tag: "data", val: data.subarray(i,i+stride) });
    assert.equal(v.progress(), BigInt(data.length));
    v.accept({ tag: "end", val: report });
    assert.deepEqual(v.finish(), report);
    assert.throws(() => v.finish());
  } finally { dispose(v); }
}
const wrong = api.start(request, "f".repeat(64));
try {
  wrong.accept({ tag: "begin", val: request });
  wrong.accept({ tag: "data", val: data });
  assert.throws(() => wrong.accept({ tag: "end", val: report }));
  assert.throws(() => wrong.finish());
} finally { dispose(wrong); }
const truncated = api.start(request, sha256);
try {
  truncated.accept({ tag: "begin", val: request });
  assert.throws(() => truncated.finish());
} finally { dispose(truncated); }
console.log("WIT component ABI: variable frames, full-width u64, integrity, terminal state");
