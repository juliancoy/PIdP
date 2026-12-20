import { FaceLandmarker, FilesetResolver } from '/vision.mjs'

export async function openFaceLandmarker() {
  const vision = await FilesetResolver.forVisionTasks('/wasm')
  return FaceLandmarker.createFromOptions(vision, {
    baseOptions: { modelAssetPath: '/face_landmarker.task' },
    runningMode: 'VIDEO', numFaces: 2, outputFaceBlendshapes: true, outputFacialTransformationMatrixes: true,
  })
}

export function movementScores(result) {
  if (result.faceLandmarks.length !== 1) return null
  const coefficients = result.faceBlendshapes[0]?.categories
  if (!coefficients) return null
  const score = (name) => coefficients.find(value => value.categoryName === name)?.score
  return { eyes: Math.min(score('eyeBlinkLeft'), score('eyeBlinkRight')), mouth: score('jawOpen') }
}

// MediaPipe mesh indices for the inner lip centers and outer mouth corners.
export function mouthGeometry(points, width, height) {
  const upper = points?.[13], lower = points?.[14]
  const left = points?.[61], right = points?.[291]
  if (!(width > 0 && height > 0) || !upper || !lower || !left || !right) return null
  const distance = (a, b) => Math.hypot((a.x - b.x) * width, (a.y - b.y) * height)
  const gap = distance(upper, lower)
  const span = distance(left, right)
  if (!Number.isFinite(gap) || !Number.isFinite(span) || span <= 0) return null
  return { gap, span, ratio: gap / span, upper, lower, left, right }
}


export function facePose(result, frameWidth, frameHeight) {
  const points = result.faceLandmarks[0]
  const matrix = result.facialTransformationMatrixes?.[0]
  if (result.faceLandmarks.length !== 1 || !points?.length) return { issue: 'Keep one face visible in the camera.' }
  let top = 1, bottom = 0, left = 1, right = 0
  for (const { x, y, z } of points) {
    if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(z)) {
      return { issue: 'Hold still so the camera can track your face.' }
    }
    top = Math.min(top, y)
    bottom = Math.max(bottom, y)
    left = Math.min(left, x)
    right = Math.max(right, x)
  }
  if (top < 0.03 || bottom > 0.97 || left < 0.03 || right > 0.97) {
    return { issue: 'Keep your whole face inside the frame.' }
  }
  const height = bottom - top
  if (height < 0.32 || height * frameHeight < 112 || (right - left) * frameWidth < 72) return { issue: 'Move closer to the camera.' }
  if (height > 0.85) return { issue: 'Move a little farther from the camera.' }

  // MediaPipe serializes the matrix column-major. Column 2 is face-forward;
  // positive camera X points toward the subject's left before preview mirroring.
  const data = matrix?.data
  if (matrix?.rows !== 4 || matrix?.columns !== 4 || data?.length !== 16
      || !data.every(Number.isFinite)) return { issue: 'Hold still so the camera can estimate your head angle.' }
  const [xx, xy, xz] = data.slice(0, 3)
  const [yx, yy, yz] = data.slice(4, 7)
  const [x, y, z] = data.slice(8, 11)
  const scale = Math.hypot(x, y, z)
  const volume = x * (xy * yz - xz * yy) + y * (xz * yx - xx * yz) + z * (xx * yy - xy * yx)
  if (scale < 1e-4 || Math.abs(volume / scale ** 3 - 1) > 0.1
      || Math.abs(Math.hypot(xx, xy, xz) / scale - 1) > 0.05
      || Math.abs(Math.hypot(yx, yy, yz) / scale - 1) > 0.05) {
    return { issue: 'Hold still so the camera can estimate your head angle.' }
  }
  if (z <= 0) return { issue: 'Look toward the camera.' }
  const degrees = 180 / Math.PI
  const yaw = Math.atan2(x, z) * degrees
  const pitch = Math.atan2(y, Math.hypot(x, z)) * degrees
  if (Math.abs(pitch) > 25) return { yaw, pitch, issue: 'Keep your chin level with the camera.' }
  return { yaw, pitch }
}
