// The app in Chromium with a fake core: choosing a language, live data shown
// again in it, right to left, and nothing wider than a phone.
//   PLAYWRIGHT_MODULE=…/playwright/index.mjs node tests/languages-ui.mjs
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname } from 'node:path'
const { chromium } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright')
const dist = new URL('../dist/', import.meta.url)
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json' }
const server = createServer(async (request, response) => {
  const path = new URL(request.url, 'http://x').pathname.slice(1) || 'index.html'
  try { const body = await readFile(new URL(path, dist)); response.writeHead(200, { 'Content-Type': types[extname(path)] ?? 'text/plain' }).end(body) }
  catch { response.writeHead(404).end() }
}).listen(0, '127.0.0.1')
await new Promise(done => server.once('listening', done))
const origin = `http://127.0.0.1:${server.address().port}`
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined })
try {
  const context = await browser.newContext({ locale: 'sv-SE', viewport: { width: 360, height: 780 } })
  await context.addInitScript(() => {
    const now = Date.now()
    const replies = {
      overview: { app_version: '0', sharing: true, token_hint: 'abc…', quic_peer_id: 'f'.repeat(64), quic_port: 8443,
        connections: [{ kind: 'Wi-Fi', interface: 'wlan0', url: 'https://192.0.2.7:8443', quic_pairing: 'q', pairing: 'p', curl: 'c', qr_svg: '' }],
        clients: [{ active: true, address: '192.0.2.9', authorized: true, transports: ['quic'], rejected: 2, last_seen_ms: now - 5000, requests: 3, bytes_in: 1, bytes_out: 2, last_request: 'GET /<b>x</b>' }],
        objects: 12, object_bytes: 4000, data_root: '/data/rbq', warnings: ['Storage'], moving: { phase: 'copying', files_done: 1, files_total: 2, bytes_done: 1, bytes_total: 2 },
        mneme: { snapshots: 1, stored_bytes: 1, logical_bytes: 2, missing_chunks: 1 }, layers: [{ layer: 'git', snapshots: 2, stored_bytes: 1, logical_bytes: 2 }] },
      volumes: [{ current: true, total_bytes: 100, available_bytes: 50, kind: 'internal', label: 'Data', writable: true, path: '/data' }],
      paired_devices: [{ peer: 'a'.repeat(64), role: 'client', name: null, scopes: { write: false } }],
      dash_status: { pending: [], credentials: [{ id: 'k', expires_at: now / 1000 + 86400, audience: { endpoint: 'https://dash.example/api' }, scopes: ['append'], disabled: false }] },
    }
    window.__TAURI__ = { core: { invoke: async command => replies[command] } }
  })
  const page = await context.newPage(), errors = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto(origin)
  await page.getByRole('heading', { name: 'Lagring' }).waitFor()
  await page.getByText('Ett enhetsbevis går ut inom en vecka.').waitFor()
  assert.equal(await page.evaluate(() => localStorage.getItem('ragbaz.language')), null, 'a guess is not saved')
  assert.equal(await page.locator('#warnings .note').innerText(), 'Storage', 'what the core says is shown as it is')
  assert.equal(await page.locator('#clients b b').count(), 0, 'data stays text')
  const picker = page.locator('#language-picker')
  assert.equal(await picker.locator('optgroup').count(), 4)
  assert.equal(await picker.locator('option').count(), 27)
  for (const [code, storage, active] of [['fi', 'Tallennustila', '1 aktiivista'], ['es', 'Almacenamiento', '1 activos'], ['de', 'Speicher', '1 aktiv'], ['fr', 'Stockage', '1 actifs'],
    ['ru', 'Хранилище', 'активных: 1'], ['zh', '存储', '1 个活动'], ['ar', 'التخزين', '1 نشطة'], ['en', 'Storage', '1 active']]) {
    await picker.selectOption(code)
    await page.getByRole('heading', { name: storage }).waitFor()
    await page.waitForFunction(text => document.querySelector('#client-count').textContent.replace(/[\u2068\u2069]/g, '') === text, active)
    assert.equal(await page.locator('html').getAttribute('dir'), code === 'ar' ? 'rtl' : 'ltr')
    const width = await page.evaluate(() => document.documentElement.scrollWidth)
    assert.ok(width <= 360, `${code} is ${width} wide`)
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/app-${code}.png`, fullPage: true })
  }
  await picker.selectOption('se')
  await page.getByText('Det finns inga texter på det här språket än.').waitFor()
  await page.reload()
  await page.getByText('Det finns inga texter på det här språket än.').waitFor()
  assert.equal(await picker.inputValue(), 'se')
  // Without its texts the app still works, in English.
  await page.route('**/languages/*.json', route => route.abort())
  await page.reload()
  await page.getByRole('heading', { name: 'Storage' }).waitFor()
  await page.getByText('1 active').waitFor()
  assert.deepEqual(errors, [])
  console.log('App language checks passed')
} finally { await browser.close(); server.close() }
