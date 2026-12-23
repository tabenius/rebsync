// Every text of the app exists in every language, nothing stale remains, and
// the shared list is the pinned one.
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
const read = name => readFileSync(new URL('./dist/' + name, import.meta.url), 'utf8')
const html = read('index.html'), module = read('language.js')
const [markup, script] = html.split('<main>')[1].split('<script type="module">')
const SAME = new Set(['RAGBAZ', 'Rebeqah', 'Dash', 'Explorer', 'curl', 'rbq companion'])
const decode = text => text.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')

export function texts() {
  const found = new Set(), add = text => { text = decode(text).trim().replace(/\s+/g, ' '); if (/[A-Za-z]{2}/.test(text)) found.add(text) }
  const plain = markup.replace(/<!--[\s\S]*?-->/g, '').replace(/<code[\s\S]*?<\/code>/g, '<code>')
  for (const [, , value] of plain.matchAll(/\b(aria-label|title)="([^"]*)"/g)) add(value)
  for (const text of plain.split(/<[^>]*>/)) add(text)
  for (const [, text] of (script + module).matchAll(/\b(?:tr|h|say|toast)\(("(?:[^"\\]|\\.)*")/g)) add(JSON.parse(text))
  const attention = script.slice(script.indexOf('function deviceAttention'), script.indexOf('function renderDash('))
  for (const [, text] of attention.matchAll(/return ("[^"]+")/g)) add(JSON.parse(text))
  for (const same of SAME) found.delete(same)
  return found
}

test('the list of languages is the pinned one from ragbaz-common', () => {
  const pin = JSON.parse(read('languages/PIN.json'))
  assert.match(pin.commit, /^[a-f0-9]{40}$/)
  for (const [name, digest] of Object.entries(pin.files)) {
    const data = Buffer.from(read('languages/' + name))
    if (name === 'languages.js') assert.equal(read('../../../crates/rbq-native/assets/term/languages.js'), String(data), 'the terminal page has the same list')
    assert.equal(createHash('sha1').update(`blob ${data.length}\0`).update(data).digest('hex'), digest, name)
  }
})
test('every text is in every language', () => {
  const wanted = texts()
  assert.ok(wanted.size > 100)
  const offered = JSON.parse(module.match(/AVAILABLE = (\[.*?\])/)[1]).filter(code => code !== 'en').sort()
  const files = readdirSync(new URL('./dist/languages/', import.meta.url)).filter(f => /^[a-z]+\.json$/.test(f)).map(f => f.slice(0, -5)).sort()
  assert.deepEqual(files, offered)
  const values = text => (text.match(/\{\w+\}/g) ?? []).sort()
  for (const code of files) {
    const catalogue = JSON.parse(read(`languages/${code}.json`))
    assert.deepEqual([...wanted].filter(en => !catalogue[en]?.trim()), [], `${code}: missing`)
    assert.deepEqual(Object.keys(catalogue).filter(en => !wanted.has(en)), [], `${code}: no longer used`)
    for (const [en, text] of Object.entries(catalogue)) assert.deepEqual(values(text), values(en), `${code}: ${en}`)
  }
})
test('the terminal page has every text in every language', async () => {
  const client = read('../../../crates/rbq-native/assets/term/client.js')
  const { TEXTS } = await import('../../crates/rbq-native/assets/term/texts.js')
  const wanted = [...new Set([...client.matchAll(/\b(?:show|tr)\(('[^']*'|"[^"]*")/g)].map(m => m[1].slice(1, -1)).concat('starting…', 'not authorised'))].sort()
  assert.deepEqual(Object.keys(TEXTS).sort(), JSON.parse(module.match(/AVAILABLE = (\[.*?\])/)[1]).filter(code => code !== 'en').sort())
  for (const [code, texts] of Object.entries(TEXTS)) assert.deepEqual(Object.keys(texts).sort(), wanted, code)
})
