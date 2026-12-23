#!/usr/bin/env node
// Writes contracts/sealed-template.v1.vectors.json, and checks every expected
// outcome with the JavaScript validator that Pieces owns:
//
//   node scripts/generate_sealed_template_vectors.mjs PIECES/public/mallinstans-format.js COMMIT [--check]
//
// The envelopes are fixed filler bytes. No content, passphrase or key exists.
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'

const [formatPath, commit, flag] = process.argv.slice(2)
if (!formatPath || !/^[0-9a-f]{40}$/.test(commit ?? '')) throw Error('Give the format module and the Pieces commit it is from.')
const source = readFileSync(resolve(formatPath))
// Imported from its bytes, so its package's module type does not matter.
const { validateEnvelope, MAX_ENVELOPE_BYTES } = await import(`data:text/javascript;base64,${source.toString('base64')}`)
const filler = (length, byte) => Buffer.alloc(length, byte).toString('base64')
const recipient = (byte) => ({ type: 'passphrase', kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt: filler(16, byte) }, iv: filler(12, byte), wrapped: filler(48, byte) })
const base = () => ({ schema: 'ragbaz.mallinstans-krypterad/v1', id: '00000000-0000-4000-8000-000000000000', cipher: 'AES-256-GCM', iv: filler(12, 1), ciphertext: filler(64, 2), recipients: [recipient(3)] })
const cases = []
function add(name, expect, change = () => {}) {
  const envelope = base()
  const text = change(envelope) ?? JSON.stringify(envelope)
  cases.push({ name, expect, text })
}
const bad = 'malformed_sealed_template'
add('one passphrase', 'ok')
add('a passphrase and a file recovery code', 'ok', e => { e.recipients.push(recipient(4)) })
add('the most key derivation rounds', 'ok', e => { e.recipients[0].kdf.iterations = 2000000 })
add('plaintext filled template', bad, () => JSON.stringify({ schema: 'ragbaz.mallinstans/v1', values: { namn: 'Exempel' } }))
add('plaintext beside the ciphertext', bad, e => { e.values = { namn: 'Exempel' } })
add('an encrypted case is another format', bad, e => { e.schema = 'ragbaz.arendepaket-krypterat/v1' })
add('unknown cipher', bad, e => { e.cipher = 'AES-128-GCM' })
add('id is not a random UUID', bad, e => { e.id = '00000000-0000-1000-8000-000000000000' })
add('no recipient', bad, e => { e.recipients = [] })
add('nine recipients', bad, e => { e.recipients = Array.from({ length: 9 }, (_, i) => recipient(i)) })
add('unknown recipient type', bad, e => { e.recipients[0].type = 'x25519' })
add('too few key derivation rounds', bad, e => { e.recipients[0].kdf.iterations = 599999 })
add('too many key derivation rounds', bad, e => { e.recipients[0].kdf.iterations = 2000001 })
add('the passphrase is included', bad, e => { e.recipients[0].passphrase = 'example' })
add('short salt', bad, e => { e.recipients[0].kdf.salt = filler(15, 3) })
add('ciphertext without content', bad, e => { e.ciphertext = filler(16, 2) })
add('base64 without padding', bad, e => { e.ciphertext = e.ciphertext.replace(/=+$/, '') })
add('base64 with stray trailing bits', bad, e => { e.ciphertext = e.ciphertext.replace(/.==$/, 'h==') })
add('not JSON', bad, () => 'mall')

for (const { name, expect, text } of cases) {
  let outcome = 'ok'
  try { validateEnvelope(JSON.parse(text)) } catch { outcome = bad }
  if (outcome !== expect) throw Error(`${name}: the Pieces validator says ${outcome}, not ${expect}`)
}
const output = JSON.stringify({
  format: { repository: 'tabenius/pieces.ragbaz', path: 'public/mallinstans-format.js', commit, sha256: createHash('sha256').update(source).digest('hex') },
  max_envelope_bytes: MAX_ENVELOPE_BYTES,
  cases,
}, null, 2) + '\n'
const target = new URL('../contracts/sealed-template.v1.vectors.json', import.meta.url)
if (flag === '--check') {
  if (readFileSync(target, 'utf8') !== output) throw Error('The vectors are stale. Run this script without --check.')
} else writeFileSync(target, output)
console.log(`${cases.length} vectors agree with ${commit.slice(0, 7)}`)
