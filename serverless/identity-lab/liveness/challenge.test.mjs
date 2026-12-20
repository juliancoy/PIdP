import assert from 'node:assert/strict'
import test from 'node:test'
import { createChallenge } from './challenge.mjs'

const neutral = { eyes: 0, mouth: 0 }
const closed = { ...neutral, eyes: 0.9 }
const open = { ...neutral, mouth: 0.9 }

test('completes two gestures in the chosen order after neutral, hold, and release', () => {
  const challenge = createChallenge(0, ['mouth', 'eyes'])
  for (const [time, scores] of [[0, neutral], [100, closed], [300, closed], [400, neutral], [500, open], [680, open]]) {
    assert.equal(challenge.observe(time, scores), 'waiting')
    assert.equal(challenge.step, 1)
  }
  assert.equal(challenge.observe(780, neutral), 'waiting')
  assert.equal(challenge.step, 2)
  for (const [time, scores] of [[880, neutral], [980, closed], [1080, undefined], [1150, closed]]) {
    assert.equal(challenge.observe(time, scores), 'waiting')
  }
  assert.equal(challenge.observe(1250, neutral), 'completed')
})

test('discarded faces, stale images, and the deadline cannot advance the exercise', () => {
  const challenge = createChallenge(0, ['eyes', 'mouth'])
  for (const [time, scores] of [[0, neutral], [100, closed], [500, null], [600, closed], [800, closed], [900, neutral], [1000, closed], [1600, closed], [1700, neutral]]) {
    assert.equal(challenge.observe(time, scores), 'waiting')
    assert.equal(challenge.step, 1)
  }
  assert.equal(challenge.observe(20_000, neutral), 'expired')
  assert.equal(challenge.observe(20_100, closed), 'expired')
})

test('a prompted turn needs good geometry, the right direction, and a return to center', () => {
  for (const [direction, sign] of [['left', 1], ['right', -1]]) {
    const challenge = createChallenge(0, [direction])
    for (const [time, yaw] of [[0, 0], [100, -30], [300, -30], [400, 0],
      [500, 30], [740, NaN], [800, 30], [1000, 30], [1050, 0],
      [1100, 25], [1300, 25], [1400, -25]]) {
      assert.equal(challenge.observe(time, { yaw: yaw * sign }), 'waiting')
    }
    assert.equal(challenge.observe(1500, { yaw: 4 }), 'completed')
  }
})
