const gestures = {
  eyes: ['Start with both eyes open.', 'Close both eyes and hold briefly.', 'Now open both eyes.'],
  mouth: ['Start with your mouth closed.', 'Open your mouth and hold briefly.', 'Now close your mouth.'],
  left: ['Look straight ahead.', 'Turn your head to your left and hold briefly.', 'Now look straight ahead.'],
  right: ['Look straight ahead.', 'Turn your head to your right and hold briefly.', 'Now look straight ahead.'],
}

export function createChallenge(start, order) {
  const expires = start + 20_000
  let index = 0
  let phase = 'neutral'
  let observedAt = 0
  let lastSample = start
  let outcome = 'waiting'

  return {
    get step() { return index + 1 },
    get guidance() {
      const [neutral, action, release] = gestures[order[index]]
      if (phase === 'neutral') return neutral
      if (phase === 'hold') return 'Hold that position.'
      if (phase === 'release') return release
      return action
    },
    observe(now, scores) {
      if (outcome !== 'waiting') return outcome
      if (now >= expires) return outcome = 'expired'
      if (now - lastSample > 400) phase = 'neutral'
      if (scores === undefined) return outcome
      lastSample = now
      const gesture = order[index]
      const isTurn = gesture === 'left' || gesture === 'right'
      const score = isTurn ? scores?.yaw : scores?.[gesture]
      if (!Number.isFinite(score)) {
        phase = 'neutral'
        return outcome
      }

      const neutral = isTurn ? Math.abs(score) <= 10 : score < 0.2
      const action = isTurn ? (gesture === 'left' ? score : -score) >= 22 : score >= 0.65
      if (phase === 'neutral' && neutral) phase = 'action'
      else if (phase === 'action' && action) {
        observedAt = now
        phase = 'hold'
      } else if (phase === 'hold') {
        if (!action) phase = 'action'
        else if (now - observedAt >= 150) phase = 'release'
      } else if (phase === 'release' && neutral) {
        index++
        phase = 'neutral'
        if (index === order.length) outcome = 'completed'
      }
      return outcome
    },
  }
}
