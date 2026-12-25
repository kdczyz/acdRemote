'use strict'

const fs = require('node:fs')
const path = require('node:path')

const DEFAULT_WINDOW = { width: 1080, height: 760, x: null, y: null, maximized: false }
const MIN_VISIBLE = 80

function readState(file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (parsed && typeof parsed === 'object') return parsed
  } catch {}
  return {}
}

function writeState(file, state) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  fs.writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  fs.renameSync(tmp, file)
}

function updateState(file, patch) {
  const next = { ...readState(file), ...patch }
  writeState(file, next)
  return next
}

function windowStateFrom(state) {
  const saved = state?.window && typeof state.window === 'object' ? state.window : {}
  return {
    width: Number.isFinite(saved.width) && saved.width >= 780 ? saved.width : DEFAULT_WINDOW.width,
    height: Number.isFinite(saved.height) && saved.height >= 560 ? saved.height : DEFAULT_WINDOW.height,
    x: Number.isFinite(saved.x) ? saved.x : DEFAULT_WINDOW.x,
    y: Number.isFinite(saved.y) ? saved.y : DEFAULT_WINDOW.y,
    maximized: Boolean(saved.maximized),
  }
}

/** 只接受仍与至少一块显示器有足够重叠的位置，避免拔掉外接屏后窗口“消失”。 */
function normalizeWindowPosition(bounds, workAreas = []) {
  if (!Array.isArray(workAreas) || workAreas.length === 0) return { x: undefined, y: undefined }
  const x = Number.isFinite(bounds?.x) ? Math.round(bounds.x) : null
  const y = Number.isFinite(bounds?.y) ? Math.round(bounds.y) : null
  const width = Math.max(MIN_VISIBLE, Number(bounds?.width) || DEFAULT_WINDOW.width)
  const height = Math.max(MIN_VISIBLE, Number(bounds?.height) || DEFAULT_WINDOW.height)
  if (x === null || y === null) return { x: undefined, y: undefined }
  const visible = workAreas.some((area) => {
    if (!area) return false
    const ax = Number(area.x) || 0
    const ay = Number(area.y) || 0
    const aw = Number(area.width) || 0
    const ah = Number(area.height) || 0
    const overlapX = Math.min(x + width, ax + aw) - Math.max(x, ax)
    const overlapY = Math.min(y + height, ay + ah) - Math.max(y, ay)
    return overlapX >= MIN_VISIBLE && overlapY >= MIN_VISIBLE
  })
  return visible ? { x, y } : { x: undefined, y: undefined }
}

module.exports = {
  DEFAULT_WINDOW,
  MIN_VISIBLE,
  readState,
  writeState,
  updateState,
  windowStateFrom,
  normalizeWindowPosition,
}
