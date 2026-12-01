// Actual compiled WASM client, not a JS reimplementation of SHA-256.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { WasmRangeVerifier, encode_request } = require(process.argv[2]);
const data = Buffer.alloc(65540, 7);
const req = { schema: "rbq.stream-read.v1", grant: "a".repeat(32), offset: 3, length: data.length };
const digest = crypto.createHash("sha256").update(data).digest("hex");
const header = Buffer.from(JSON.stringify(req));
const trailer = Buffer.from(JSON.stringify({ schema: "rbq.stream-report.v1", grant: req.grant, offset: req.offset, length: req.length, sha256: digest }));
const framed = Buffer.from(encode_request(JSON.stringify(req)));
assert.equal(framed[0], 1);
assert.deepEqual(JSON.parse(framed.subarray(5).toString()), req);
function complete(v) {
  v.accept_frame(2, header);
  v.accept_frame(3, data.subarray(0, 65536));
  v.accept_frame(3, data.subarray(65536));
  v.accept_frame(4, trailer);
}
const ok = new WasmRangeVerifier(JSON.stringify(req), digest);
complete(ok);
assert.deepEqual(Buffer.from(ok.finish()), data);
assert.equal(ok.is_finished(), true);
assert.throws(() => ok.finish());
const truncated = new WasmRangeVerifier(JSON.stringify(req), digest);
truncated.accept_frame(2, header);
assert.throws(() => truncated.finish());
const bad = new WasmRangeVerifier(JSON.stringify(req), "f".repeat(64));
assert.throws(() => complete(bad));
assert.throws(() => bad.finish());
const trailing = new WasmRangeVerifier(JSON.stringify(req), digest);
complete(trailing);
assert.throws(() => trailing.accept_frame(3, Buffer.from("x")));
assert.throws(() => trailing.finish());
console.log("compiled WASM verifier: valid, truncated, wrong digest, trailing frame");
