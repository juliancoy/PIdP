import assert from 'node:assert/strict'
import { chromium, devices } from '@playwright/test'

const origin = new URL(process.env.LIVENESS_LAB_URL || 'http://127.0.0.1:8892/')
if (origin.hostname !== '127.0.0.1') throw new Error('Use a loopback lab.')
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome',
  headless: true,
  args: ['--use-fake-device-for-media-stream'],
})

try {
  for (const name of ['Pixel 7', 'iPhone 13']) {
    const { defaultBrowserType: _, ...profile } = devices[name]
    const context = await browser.newContext(profile)
    await context.route('**/*', route =>
      new URL(route.request().url()).origin === origin.origin && route.request().method() === 'GET'
        ? route.continue()
        : route.abort()
    )
    // Track state is checked on the original stream after it detaches.
    await context.addInitScript(() => {
      const media = navigator.mediaDevices
      const original = media.getUserMedia.bind(media)
      media.getUserMedia = async constraints => {
        const stream = await original(constraints)
        window.testTracks = stream.getTracks()
        return stream
      }
    })
    const page = await context.newPage()
    const errors = []
    page.on('pageerror', error => errors.push(error.message))
    const button = page.getByRole('button', { name: 'Enable camera' })
    const status = page.getByRole('status')
    const wait = text => status.getByText(text, { exact: true }).waitFor({ timeout: 15_000 })
    const tracksEnded = () => page.waitForFunction(() =>
      window.testTracks?.length > 0 && window.testTracks.every(track => track.readyState === 'ended')
    )

    await page.goto(origin.href)
    await button.click()
    await wait('Camera permission was denied. Enable it in your camera settings to try again.')
    await context.grantPermissions(['camera'], { origin: origin.origin })
    await page.reload()

    await button.click()
    await wait('Keep one face visible in the camera.')
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false)
    assert.equal(await page.evaluate(() => window.testTracks.some(track => track.kind === 'audio')), false)
    await page.getByRole('button', { name: 'Cancel' }).click()
    await wait('Exercise cancelled.')
    await tracksEnded()

    await button.click()
    await wait('Keep one face visible in the camera.')
    await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: true })
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await wait('Camera stopped. Start again when ready.')
    await tracksEnded()

    await page.reload()
    await page.clock.install()
    await button.click()
    await wait('Keep one face visible in the camera.')
    await page.clock.fastForward(21_000)
    await wait('The exercise timed out. Try again when ready.')
    await tracksEnded()
    assert.deepEqual(errors, [])
    console.log(`${name} viewport in Chromium: permission denial, blank input, no overflow, no microphone, cancel, background, and timeout passed.`)
    await context.close()
  }
} finally {
  await browser.close()
}
