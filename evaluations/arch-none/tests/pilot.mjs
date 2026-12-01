// Runs the jco-transpiled pilot against the vendored JavaScript ragbaz:host.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

const { casRoundtrip, nonce } = await import(process.argv[2]);
const domain = "0123456789abcdef0123456789abcdef";
const data = new TextEncoder().encode("hello");
const digest = createHash("sha256").update(data).digest("hex");

const key = casRoundtrip(domain, data);
assert.equal(key, `cas/v1/domains/${domain}/chunks/sha256/${digest.slice(0, 2)}/${digest}`);
assert.equal(casRoundtrip(domain, data), key, "re-putting identical bytes is idempotent");
const [a, b] = [nonce(), nonce()];
assert.match(a, /^[0-9a-f]{32}$/);
assert.notEqual(a, b);
assert.throws(() => casRoundtrip("not-hex", data), (e) => /32 lowercase hexadecimal/.test(e.payload));
console.log("pilot ok under the JavaScript host:", key);
