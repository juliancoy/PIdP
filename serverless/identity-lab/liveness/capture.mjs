import { FaceLandmarker } from '/vision.mjs'
import { openFaceLandmarker, movementScores, mouthGeometry, facePose } from './detector.mjs'
import { createChallenge } from './challenge.mjs'

const preview = document.querySelector('#preview')
const camera = document.querySelector('#camera')
const feedback = document.querySelector('#feedback')
const overlay = document.querySelector('#landmarks')
const drawing = overlay.getContext('2d')
const mouthRatio = document.querySelector('#mouth-ratio')
const headAngle = document.querySelector('#head-angle')
const geometryStatus = document.querySelector('#geometry-status')
const contours = [
  ...FaceLandmarker.FACE_LANDMARKS_FACE_OVAL,
  ...FaceLandmarker.FACE_LANDMARKS_LEFT_EYE,
  ...FaceLandmarker.FACE_LANDMARKS_RIGHT_EYE,
  ...FaceLandmarker.FACE_LANDMARKS_LIPS,
]
const meters = ['eyes', 'mouth'].map(key => ({
  key, meter: document.querySelector('#' + key), label: document.querySelector('#' + key + '-score'),
}))
const start = document.querySelector('#start')
const cancel = document.querySelector('#cancel')
const status = document.querySelector('#status')
const success = document.querySelector('#success')
const successTitle = document.querySelector('#success-title')
const nextCheck = document.querySelector('#next-check')
const actions = start.parentElement
const scheduleKey = 'pidp-lab-next-camera-check'
let dueAt = 0
let reviewTimer
try {
  dueAt = Number(localStorage.getItem(scheduleKey)) || 0
} catch {
  // Capture remains available even when storage is disabled.
}

function refreshSchedule(completed = false) {
  clearTimeout(reviewTimer)
  const remaining = dueAt - Date.now()
  const current = Number.isFinite(remaining) && remaining > 0
  if (!current && !success.hidden) message('Your monthly camera check is due.')
  success.hidden = !current
  actions.hidden = current
  status.hidden = current
  success.classList.toggle('is-new', completed)
  successTitle.textContent = completed ? 'Congratulations!' : 'Camera check complete'
  if (current) {
    const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'long' }).format(dueAt)
    nextCheck.textContent = `Your next camera check is due ${date}.`
    reviewTimer = setTimeout(refreshSchedule, Math.min(remaining, 3_600_000))
  }
  if (completed) successTitle.focus()
}

function completeCheck(attempt) {
  const next = new Date()
  const day = next.getDate()
  next.setDate(1)
  next.setMonth(next.getMonth() + 1)
  const lastDay = new Date(next.getFullYear(), next.getMonth() + 1, 0).getDate()
  next.setDate(Math.min(day, lastDay))
  dueAt = next.getTime()
  try {
    localStorage.setItem(scheduleKey, String(dueAt))
  } catch {
    // The current page can still show the result.
  }
  stop(attempt, 'Camera check complete.')
  refreshSchedule(true)
}
let active

function message(text) {
  if (status.textContent !== text) status.textContent = text
}

function showDetection(points, scores, pose) {
  const yaw = Math.round(pose?.yaw)
  headAngle.textContent = Number.isFinite(yaw)
    ? (yaw === 0 ? '0° · centered' : `${Math.abs(yaw)}° · ${yaw > 0 ? 'left' : 'right'}`)
    : 'Waiting for pose'
  geometryStatus.textContent = pose?.issue ?? (pose ? 'Face in frame · pose tracked' : 'Waiting for a face')
  const { videoWidth: width, videoHeight: height } = preview
  if (overlay.width !== width) overlay.width = width
  if (overlay.height !== height) overlay.height = height
  drawing.clearRect(0, 0, width, height)
  const mouth = mouthGeometry(points, width, height)
  function segment(a, b) {
    drawing.moveTo(a.x * width, a.y * height)
    drawing.lineTo(b.x * width, b.y * height)
  }
  if (points) {
    drawing.beginPath()
    for (const { start, end } of contours) {
      const a = points[start], b = points[end]
      if (!a || !b) continue
      segment(a, b)
    }
    drawing.strokeStyle = '#8bffe1'
    drawing.lineWidth = Math.max(2, width / 180)
    drawing.stroke()
  }
  if (mouth) {
    drawing.beginPath()
    segment(mouth.left, mouth.right)
    segment(mouth.upper, mouth.lower)
    drawing.strokeStyle = '#ffdc72'
    drawing.stroke()
  }
  mouthRatio.textContent = mouth
    ? `${mouth.gap.toFixed(1)} px ÷ ${mouth.span.toFixed(1)} px = ${(100 * mouth.ratio).toFixed(1)}%`
    : 'Waiting for a face'
  for (const { key, meter, label } of meters) {
    const score = scores?.[key]
    const hasScore = Number.isFinite(score)
    meter.value = hasScore ? score : 0
    label.textContent = hasScore ? `${Math.round(score * 100)} / 100` : 'Waiting for a score'
  }
}

function stop(attempt, text) {
  if (active !== attempt) return
  active = null
  clearTimeout(attempt.timer)
  attempt.stream?.getTracks().forEach(track => track.stop())
  attempt.landmarker?.close()
  preview.srcObject = null
  showDetection(null, null)
  camera.hidden = true
  feedback.hidden = true
  start.disabled = false
  cancel.disabled = true
  message(text)
}

start.addEventListener('click', async () => {
  if (active || dueAt > Date.now()) return
  const attempt = active = {}
  start.disabled = true
  cancel.disabled = false
  message('Waiting for camera permission…')
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: { facingMode: 'user', width: { ideal: 480 }, height: { ideal: 360 } },
    })
    if (active !== attempt) {
      stream.getTracks().forEach(track => track.stop())
      return
    }
    attempt.stream = stream
    stream.getVideoTracks()[0].addEventListener('ended', () => stop(attempt, 'Camera disconnected. Try again.'))
    message('Loading the local face model…')
    const landmarker = await openFaceLandmarker()
    if (active !== attempt) {
      landmarker.close()
      return
    }
    attempt.landmarker = landmarker
    preview.srcObject = stream
    camera.hidden = false
    feedback.hidden = false
    await preview.play()
    if (active !== attempt) return
    const draw = crypto.getRandomValues(new Uint8Array(1))[0]
    const order = ['mouth', draw & 1 ? 'left' : 'right']
    if (draw & 2) order.reverse()
    const challenge = createChallenge(performance.now(), order)
    let lastVideoTime = -1
    let faceCount = 0
    let pose
    const tick = () => {
      if (active !== attempt) return
      let observed
      try {
        if (preview.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA && preview.currentTime !== lastVideoTime) {
          lastVideoTime = preview.currentTime
          const result = landmarker.detectForVideo(preview, performance.now())
          faceCount = result.faceLandmarks.length
          const scores = movementScores(result)
          pose = faceCount === 1 ? facePose(result, preview.videoWidth, preview.videoHeight) : null
          observed = pose && !pose.issue ? { ...scores, yaw: pose.yaw } : null
          showDetection(faceCount === 1 ? result.faceLandmarks[0] : null, scores, pose)
        }
      } catch {
        stop(attempt, 'The face model could not process the camera. Try again.')
        return
      }
      const outcome = challenge.observe(performance.now(), observed)
      if (outcome === 'completed') {
        completeCheck(attempt)
      } else if (outcome === 'expired') {
        stop(attempt, 'The exercise timed out. Try again when ready.')
      } else {
        const instruction = faceCount === 1
          ? `Step ${challenge.step} of ${order.length}. ${pose?.issue ?? challenge.guidance}`
          : faceCount > 1 ? 'Move so only one face is visible in the camera.' : 'Keep one face visible in the camera.'
        message(instruction)
        attempt.timer = setTimeout(tick, 80)
      }
    }
    tick()
  } catch (error) {
    stop(attempt, error?.name === 'NotAllowedError'
      ? 'Camera permission was denied. Enable it in your camera settings to try again.'
      : 'The camera or local face model could not start. Try again.')
  }
})
cancel.addEventListener('click', () => active && stop(active, 'Exercise cancelled.'))
function stopOnExit() {
  if (active) stop(active, 'Camera stopped. Start again when ready.')
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) stopOnExit()
  else refreshSchedule()
})
refreshSchedule()
window.addEventListener('pagehide', stopOnExit)
