import { readFile, writeFile, mkdtemp, readdir, rm } from 'node:fs/promises'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createHash } from 'node:crypto'
import { chromium } from '@playwright/test'

const [manifestPath, outputPath] = process.argv.slice(2)
if (!manifestPath || !outputPath) throw new Error('Usage: node evaluate.mjs manifest.json results.json')
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'))
const base = new URL(process.env.LIVENESS_LAB_URL || 'http://127.0.0.1:8893/')
if (base.hostname !== '127.0.0.1') throw new Error('Evaluation requires a loopback lab.')
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', headless: true })
const clips = []
const exec = promisify(execFile)

async function decodeFrames(file) {
  const temp = await mkdtemp(join(tmpdir(), 'pidp-liveness-frames-'))
  try {
    await exec('ffmpeg', ['-nostdin', '-v', 'error', '-i', file, '-frames:v', '250',
      '-threads', '1', join(temp, '%06d.png')])
    const frames = (await readdir(temp)).sort()
    return await Promise.all(frames.map(frame => readFile(join(temp, frame), 'base64')))
  } finally {
    await rm(temp, { recursive: true, force: true })
  }
}
try {
  const context = await browser.newContext()
  await context.route('**/*', route => {
    const url = new URL(route.request().url())
    return url.origin === base.origin && route.request().method() === 'GET' ? route.continue() : route.abort()
  })
  await context.route(new URL('/__evaluation', base).href, route => route.fulfill({
    contentType: 'text/html',
    headers: { 'Content-Security-Policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; media-src 'self'" },
    body: '<!doctype html><title>Offline camera challenge evaluation</title>',
  }))
  const page = await context.newPage()
  await page.goto(new URL('/__evaluation', base).href)
  for (const { id, kind, file, source, sourceSha256, annotationSha256, labels } of manifest) {
    const bytes = await readFile(file)
    const images = await decodeFrames(file)
    if (!images.length) throw new Error(`No frames decoded for ${id}`)
    await page.evaluate(async labels => {
      const { createChallenge } = await import('/challenge.mjs')
      const { openFaceLandmarker, movementScores } = await import('/detector.mjs')
      const landmarker = await openFaceLandmarker()
      const challenges = [['eyes', 'mouth'], ['mouth', 'eyes']].map(order => ({
        order, challenge: createChallenge(0, order), outcome: 'waiting',
      }))
      const frameStats = { frames: 0, singleFace: 0, validScores: 0, eyeSamples: 0, mouthSamples: 0, maxEyeScore: 0, maxMouthScore: 0 }
      const eyeLabels = { closed: 0, open: 0, closedDetected: 0, openFlagged: 0, noScore: 0 }
      const sampleMs = 80
      globalThis.evaluateFrames = async images => {
        for (const image of images) {
          const frame = frameStats.frames
          const time = frame * sampleMs
          const pixels = Uint8Array.from(atob(image), char => char.charCodeAt(0))
          const bitmap = await createImageBitmap(new Blob([pixels], { type: 'image/png' }))
          let observation
          try {
            observation = movementScores(landmarker.detectForVideo(bitmap, time))
          } finally {
            bitmap.close()
          }
          frameStats.frames++
          if (observation) {
            frameStats.singleFace++
            if (Number.isFinite(observation.eyes) && Number.isFinite(observation.mouth)) {
              frameStats.validScores++
              frameStats.maxEyeScore = Math.max(frameStats.maxEyeScore, observation.eyes)
              frameStats.maxMouthScore = Math.max(frameStats.maxMouthScore, observation.mouth)
            }
            if (observation.eyes >= 0.65) frameStats.eyeSamples++
            if (observation.mouth >= 0.65) frameStats.mouthSamples++
          }
          const label = labels?.[frame]
          if (label === 'closed' || label === 'open') {
            eyeLabels[label]++
            if (!observation || !Number.isFinite(observation.eyes)) eyeLabels.noScore++
            else if (label === 'closed' && observation.eyes >= 0.65) eyeLabels.closedDetected++
            else if (label === 'open' && observation.eyes >= 0.65) eyeLabels.openFlagged++
          }
          for (const trial of challenges) trial.outcome = trial.challenge.observe(time, observation)
        }
      }
      globalThis.finishEvaluation = () => {
        landmarker.close()
        return {
          ...frameStats,
          ...(labels ? { eyeLabels } : {}),
          orders: challenges.map(({ order, challenge, outcome }) => ({
            order, completed: outcome === 'completed', gesturesObserved: challenge.step - 1,
          })),
        }
      }
    }, labels)
    for (let index = 0; index < images.length; index += 12) {
      await page.evaluate(batch => globalThis.evaluateFrames(batch), images.slice(index, index + 12))
    }
    const metrics = await page.evaluate(() => globalThis.finishEvaluation())
    clips.push({ id, kind, source, sourceSha256, annotationSha256, inputSha256: createHash('sha256').update(bytes).digest('hex'), ...metrics })
    console.log(id, metrics.frames, metrics.orders.map(trial => trial.gesturesObserved).join('/'))
  }
} finally {
  await browser.close()
  await writeFile(outputPath, JSON.stringify({ sampleIntervalMs: 80, clipLimitSeconds: 20, clips }, null, 2) + '\n')
}
