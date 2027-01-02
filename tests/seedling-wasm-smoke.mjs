import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import init,{planEvacuationJson,seedlingUnitJson} from '../../dist/rbq-wasm/rebsync_core.js';
await init(await readFile(new URL('../../dist/rbq-wasm/rebsync_core_bg.wasm',import.meta.url)));
const enc=new TextEncoder(),dec=new TextDecoder();
assert.throws(()=>planEvacuationJson(enc.encode('{"schema":"invalid"}')),/unknown evacuation|missing field|unknown|invalid/i);
const capsule=enc.encode('fixture-capsule');
const digest=''; // computed using browser-compatible Web Crypto in the test runtime
const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',capsule)),x=>x.toString(16).padStart(2,'0')).join('');
const unit=JSON.parse(dec.decode(seedlingUnitJson(capsule,'0123456789abcdef0123456789abcdef',hash,true,80,2)));
assert.equal(unit.original_sha256,hash);
assert.equal(unit.transfer_sha256,hash);
assert.equal(unit.fidelity,'exact');
assert.equal(unit.exact_required,true);
assert.equal(unit.private,true);
assert.ok(!('authorized' in unit));
assert.ok(!('receipt_sha256' in unit));
assert.throws(()=>seedlingUnitJson(enc.encode('tampered'),'0123456789abcdef0123456789abcdef',hash,true,80,2),/mismatch/);
console.log('Real wasm-bindgen JavaScript exports pass in Node WebAssembly runtime');
