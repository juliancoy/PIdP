import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'

const model = new URL('../../../.local/liveness-lab/face_landmarker.task', import.meta.url)
const expected = '64184e229b263107bc2b804c6625db1341ff2bb731874b0bcc2fe6544e0bc9ff'
const modelBytes = await readFile(model).catch(() => {
  throw new Error('Face Landmarker model missing. Follow the liveness lab setup in docs/account-oauth.md.')
})
if (createHash('sha256').update(modelBytes).digest('hex') !== expected) {
  throw new Error('Face Landmarker model fingerprint mismatch.')
}

const packageRoot = new URL('../../node_modules/@mediapipe/tasks-vision/', import.meta.url)
const files = new Map([
  ['/', ['text/html; charset=utf-8', new URL('index.html', import.meta.url)]],
  ['/capture.mjs', ['text/javascript', new URL('capture.mjs', import.meta.url)]],
  ['/detector.mjs', ['text/javascript', new URL('detector.mjs', import.meta.url)]],
  ['/challenge.mjs', ['text/javascript', new URL('challenge.mjs', import.meta.url)]],
  ['/vision.mjs', ['text/javascript', new URL('vision_bundle.mjs', packageRoot)]],
])
for (const name of ['vision_wasm_internal', 'vision_wasm_module_internal']) {
  for (const [extension, type] of [['js', 'text/javascript'], ['wasm', 'application/wasm']]) {
    const path = `/wasm/${name}.${extension}`
    files.set(path, [type, new URL(path.slice(1), packageRoot)])
  }
}

const port = Number(process.env.LIVENESS_LAB_PORT || 8892)
createServer(async (req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=()')
  res.setHeader('Cache-Control', 'no-store')
  res.setHeader('X-Content-Type-Options', 'nosniff')
  if (![`127.0.0.1:${port}`, `localhost:${port}`].includes(req.headers.host)) {
    res.writeHead(400).end()
    return
  }
  if (req.method !== 'GET') {
    res.writeHead(405, { Allow: 'GET' }).end()
    return
  }
  if (req.url === '/face_landmarker.task') {
    res.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(modelBytes)
    return
  }
  const asset = files.get(req.url)
  if (!asset) {
    res.writeHead(404).end()
    return
  }
  try {
    const bytes = await readFile(asset[1])
    res.writeHead(200, { 'Content-Type': asset[0] }).end(bytes)
  } catch {
    res.writeHead(500).end('Could not load a local lab asset.')
  }
}).listen(port, '127.0.0.1', () => console.log(`PIdP liveness lab at http://127.0.0.1:${port}/`))
