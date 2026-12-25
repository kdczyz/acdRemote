/**
 * Cross-platform zero-compile fallback daemon for `host-screen`.
 *
 * Speaks the exact same loopback HTTP `/healthz` + RFC6455 WS `/ws?token=...` +
 * `DSHV` v1 binary protocol as the native `dsh-hostscreen` (C++/Swift) binary so
 * Web (`WebCodecs`) and Android (`public-bot` `MediaCodec`) viewers work seamlessly
 * on macOS, Windows, and Linux even when a prebuilt native binary or compiler is
 * not present on the host.
 *
 * Capture tiers:
 * - macOS:   ffmpeg `avfoundation` (`h264_videotoolbox` -> `libx264`)
 * - Windows: ffmpeg `gdigrab` (`libx264` -> `h264_mf`)
 * - Linux:   ffmpeg `x11grab` (`libx264`)
 * - Degraded diagnostics mode: if even `ffmpeg` is absent, still accepts WS and
 *   delivers an actionable `capture_error` control frame instead of HTTP 503.
 */
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { acceptUpgrade } from '../../remote/src/ws.mjs'
import {
  CODEC_ID,
  MSG_TYPE,
  buildCtrlJsonPacket,
  buildDshvPacket,
} from './protocol.js'

const START_CODE_4 = Buffer.from([0x00, 0x00, 0x00, 0x01])

const FFMPEG_WIN_RELEASE = 'https://github.com/eugeneware/ffmpeg-static/releases/download/b6.1.1/ffmpeg-win32-x64.gz'
const FFMPEG_WIN_MIRROR_PREFIXES = [
  '',
  'https://ghfast.top/',
  'https://gh-proxy.com/',
  'https://ghproxy.net/',
  'https://gh-proxy.org/',
]

/**
 * Zero-install fallback for Windows hosts: download a static single-file
 * ffmpeg.exe into the persistent host-screen cache when neither the native
 * dsh-hostscreen binary nor a system ffmpeg is available.
 */
export async function ensureWindowsFfmpeg({
  cacheRoot = '',
  logger = null,
  fetchImpl = fetch,
  timeoutMs = 45_000,
  totalBudgetMs = 60_000,
} = {}) {
  const root = cacheRoot || join(homedir(), '.dsh', 'botmode', 'host-screen')
  const binPath = join(root, 'bin', 'ffmpeg.exe')
  try {
    if (existsSync(binPath) && statSync(binPath).size > 10 * 1024 * 1024) return binPath
  } catch { /* ignore */ }

  const override = String(process.env.BOTSCREEN_FFMPEG_DOWNLOAD_URL || '').trim()
  const urls = override
    ? [override]
    : FFMPEG_WIN_MIRROR_PREFIXES.map(prefix => `${prefix}${FFMPEG_WIN_RELEASE}`)

  const deadline = Date.now() + totalBudgetMs
  for (const url of urls) {
    const remaining = deadline - Date.now()
    if (remaining <= 1000) break
    try {
      const ac = new AbortController()
      const timer = setTimeout(() => ac.abort(), Math.min(timeoutMs, remaining))
      timer.unref?.()
      let res
      try {
        res = await fetchImpl(url, { signal: ac.signal, redirect: 'follow' })
        if (!res || !res.ok) {
          logger?.info?.(`[host-screen] ffmpeg fallback download HTTP ${res?.status ?? 'error'} from ${url}`)
          continue
        }
        const gz = Buffer.from(await res.arrayBuffer())
        const exe = gunzipSync(gz)
        if (exe.length < 10 * 1024 * 1024) continue
        mkdirSync(dirname(binPath), { recursive: true })
        const tmp = `${binPath}.tmp-${process.pid}-${Date.now()}`
        writeFileSync(tmp, exe)
        try { rmSync(binPath, { force: true }) } catch { /* ignore */ }
        renameSync(tmp, binPath)
        logger?.info?.(`[host-screen] downloaded fallback ffmpeg -> ${binPath}`)
        return binPath
      } finally {
        clearTimeout(timer)
      }
    } catch (err) {
      logger?.warn?.(`[host-screen] ffmpeg fallback download failed (${url}): ${err?.message || err}`)
    }
  }
  return ''
}

export function findFfmpegBinary(override = '', cacheRoot = '') {
  const explicit = String(override || process.env.BOTSCREEN_FFMPEG_BIN || '').trim()
  if (explicit && existsSync(explicit)) return explicit

  const isWin = process.platform === 'win32'
  const cachedWinFfmpeg = join(
    cacheRoot || join(homedir(), '.dsh', 'botmode', 'host-screen'),
    'bin',
    'ffmpeg.exe',
  )
  const candidates = isWin
    ? [
        cachedWinFfmpeg,
        'ffmpeg.exe',
        'C:\\ProgramData\\chocolatey\\bin\\ffmpeg.exe',
        'C:\\ffmpeg\\bin\\ffmpeg.exe',
      ]
    : [
        '/opt/homebrew/bin/ffmpeg',
        '/usr/local/bin/ffmpeg',
        '/usr/bin/ffmpeg',
        'ffmpeg',
      ]

  for (const cand of candidates) {
    if (cand.includes('/') || cand.includes('\\')) {
      if (existsSync(cand)) return cand
      continue
    }
    try {
      const cmd = isWin ? 'where' : 'which'
      const out = execFileSync(cmd, [cand], { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'] })
      const first = out.split(/\r?\n/).map(s => s.trim()).find(Boolean)
      if (first && existsSync(first)) return first
    } catch { /* not in PATH */ }
  }
  return ''
}

/**
 * Stateful H.264 Annex-B Access Unit splitter.
 * Buffers arbitrary chunks from ffmpeg stdout, caches latest SPS (type 7) and
 * PPS (type 8), and emits complete picture frames (IDR type 5 with SPS+PPS
 * prepended, or non-IDR slice type 1).
 */
export class AnnexBSplitter {
  constructor() {
    this._buf = Buffer.alloc(0)
    this._sps = null
    this._pps = null
  }

  push(chunk) {
    if (!chunk || chunk.length === 0) return []
    this._buf = this._buf.length > 0 ? Buffer.concat([this._buf, chunk]) : Buffer.from(chunk)
    const starts = []
    const buf = this._buf
    for (let i = 0; i + 3 < buf.length; i += 1) {
      if (buf[i] === 0 && buf[i + 1] === 0) {
        if (buf[i + 2] === 1) {
          starts.push({ pos: i, len: 3 })
          i += 2
        } else if (i + 3 < buf.length && buf[i + 2] === 0 && buf[i + 3] === 1) {
          starts.push({ pos: i, len: 4 })
          i += 3
        }
      }
    }
    if (starts.length < 2) return []

    const frames = []
    for (let k = 0; k < starts.length - 1; k += 1) {
      const cur = starts[k]
      const nxt = starts[k + 1]
      const naluBody = buf.subarray(cur.pos + cur.len, nxt.pos)
      if (naluBody.length === 0) continue
      const nalType = naluBody[0] & 0x1f
      const withStart = Buffer.concat([START_CODE_4, naluBody])
      if (nalType === 7) {
        this._sps = withStart
      } else if (nalType === 8) {
        this._pps = withStart
      } else if (nalType === 5) {
        const parts = []
        if (this._sps) parts.push(this._sps)
        if (this._pps) parts.push(this._pps)
        parts.push(withStart)
        frames.push({
          data: Buffer.concat(parts),
          keyframe: true,
          hasConfig: Boolean(this._sps && this._pps),
        })
      } else if (nalType === 1) {
        frames.push({
          data: withStart,
          keyframe: false,
          hasConfig: false,
        })
      }
    }

    const tailStart = starts[starts.length - 1].pos
    this._buf = Buffer.from(buf.subarray(tailStart))
    return frames
  }
}

export function buildVideoFramePacket({
  seq = 1,
  codecId = CODEC_ID.h264,
  keyframe = false,
  hasConfig = false,
  ptsMs = 0,
  data = Buffer.alloc(0),
} = {}) {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data)
  const payload = Buffer.allocUnsafe(8 + body.length)
  payload[0] = codecId & 0xff
  payload[1] = (keyframe ? 1 : 0) | (hasConfig ? 2 : 0)
  payload.writeUInt16LE(0, 2)
  payload.writeUInt32LE((ptsMs >>> 0), 4)
  if (body.length > 0) body.copy(payload, 8)
  return buildDshvPacket(MSG_TYPE.VIDEO_FRAME, 0, seq, payload)
}

export function buildCursorPosPacket({ seq = 1, x = 0.5, y = 0.5, cursorSeq = 1, visible = true } = {}) {
  const payload = Buffer.alloc(16)
  payload.writeFloatLE(Math.max(0, Math.min(1, Number(x) || 0)), 0)
  payload.writeFloatLE(Math.max(0, Math.min(1, Number(y) || 0)), 4)
  payload.writeUInt32LE(cursorSeq >>> 0, 8)
  payload[12] = visible ? 1 : 0
  return buildDshvPacket(MSG_TYPE.CURSOR_POS, 0, seq, payload)
}

function detectMacAvfoundationScreenIndex(ffmpegBin) {
  try {
    // ffmpeg prints avfoundation device list to stderr and exits non-zero
    execFileSync(ffmpegBin, ['-f', 'avfoundation', '-list_devices', 'true', '-i', ''], {
      encoding: 'utf8',
      timeout: 4000,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (err) {
    const out = `${err?.stderr || ''}\n${err?.stdout || ''}`
    const match = /\[(\d+)\]\s+Capture screen 0/i.exec(out) || /\[(\d+)\]\s+Capture screen/i.exec(out)
    if (match) return match[1]
  }
  return '1'
}

function detectScreenDimensions(platform = process.platform) {
  if (platform === 'darwin') {
    try {
      const out = execFileSync('osascript', ['-e', 'tell application "Finder" to get bounds of window of desktop'], {
        encoding: 'utf8',
        timeout: 2000,
        stdio: ['ignore', 'pipe', 'ignore'],
      })
      const nums = out.split(',').map(s => Number.parseInt(s.trim(), 10)).filter(Number.isFinite)
      if (nums.length >= 4 && nums[2] > 100 && nums[3] > 100) {
        return { width: nums[2] & ~1, height: nums[3] & ~1 }
      }
    } catch { /* ignore */ }
    return { width: 1440, height: 900 }
  }
  if (platform === 'win32') {
    try {
      const out = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', 'Add-Type -AssemblyName System.Windows.Forms; $b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; "$($b.Width)x$($b.Height)"'],
        { encoding: 'utf8', timeout: 2500, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] },
      )
      const m = /(\d+)x(\d+)/.exec(out)
      if (m) return { width: Number(m[1]) & ~1, height: Number(m[2]) & ~1 }
    } catch { /* ignore */ }
    return { width: 1920, height: 1080 }
  }
  return { width: 1280, height: 720 }
}

export function buildUnavailableGuidance(platform = process.platform, extraReason = '') {
  const detail = extraReason ? `（${extraReason}）` : ''
  if (platform === 'darwin') {
    return `macOS 物理主屏幕采集组件未就绪${detail}。请安装 Xcode Command Line Tools（xcode-select --install）或安装 ffmpeg（brew install ffmpeg）后重试，并在「系统设置 → 隐私与安全性 → 录屏与系统录音」授予权限。`
  }
  if (platform === 'win32') {
    return `Windows 物理主屏幕采集组件未就绪${detail}。请安装 ffmpeg 并加入 PATH（winget install Gyan.FFmpeg），或通过 BOTSCREEN_HOST_SCREEN_BIN 指定 dsh-hostscreen.exe 后重试。`
  }
  return `Linux 物理主屏幕采集组件未就绪${detail}。请安装 ffmpeg（sudo apt install -y ffmpeg）或构建原生 dsh-hostscreen 后重试。`
}

export class FallbackHostScreenDaemon {
  constructor({
    port = 0,
    token = '',
    fps = 24,
    bitrateKbps = 10000,
    display = '',
    source = '',
    platform = process.platform,
    ffmpegBin = '',
    unavailableReason = '',
    logger = null,
  } = {}) {
    this.preferredPort = port
    this.port = 0
    this.token = token
    this.fps = Math.max(5, Math.min(60, Number(fps) || 24))
    this.bitrateKbps = Math.max(500, Math.min(20000, Number(bitrateKbps) || 10000))
    this.display = display
    this.source = source
    this.platform = platform
    this.ffmpegBin = ffmpegBin || (source === 'synthetic' ? '' : findFfmpegBinary())
    this.unavailableReason = unavailableReason
    this.logger = logger

    const dims = detectScreenDimensions(platform)
    this.width = dims.width
    this.height = dims.height
    this.activeProfile = this.ffmpegBin
      ? (platform === 'darwin' ? 'h264_hw' : 'h264_sw')
      : (source === 'synthetic' ? 'h264_sw' : 'unavailable')
    this.backend = source === 'synthetic'
      ? 'node-fallback-synthetic'
      : (this.ffmpegBin ? `node-ffmpeg-${platform}` : `node-diagnostics-${platform}`)
    this.captureError = ''
    this._seq = 1
    this._startedAt = Date.now()
    this._server = null
    this._clients = new Set()
    this._ffmpeg = null
    this._syntheticTimer = null
    this._encoderAttempt = 0
    this._closed = false
  }

  async start() {
    this._server = http.createServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1')
      if (url.pathname === '/healthz') {
        const body = JSON.stringify({
          ok: true,
          backend: this.backend,
          width: this.width,
          height: this.height,
          activeCodec: this.activeProfile,
          captureReady: Boolean(this._ffmpeg || this.source === 'synthetic'),
          captureError: this.captureError,
          clients: this._clients.size,
        })
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(body)
        return
      }
      res.writeHead(404)
      res.end('Not Found')
    })

    this._server.on('upgrade', (req, socket, head) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1')
      if (url.pathname !== '/ws') {
        socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
        socket.destroy()
        return
      }
      if (this.token && url.searchParams.get('token') !== this.token) {
        socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
        socket.destroy()
        return
      }
      const ws = acceptUpgrade(req, socket, head, { maxPayload: 16 * 1024 * 1024 })
      if (!ws) return
      this._clients.add(ws)
      ws.on('message', (payload) => {
        let msg = null
        try { msg = JSON.parse(Buffer.isBuffer(payload) ? payload.toString('utf8') : String(payload)) } catch {}
        if (msg && typeof msg === 'object') this.#handleControl(ws, msg)
      })
      const onClose = () => {
        this._clients.delete(ws)
        if (this._clients.size === 0) this.#stopCapture()
      }
      ws.on('close', onClose)
      ws.on('error', onClose)
    })

    await new Promise((resolveListen, rejectListen) => {
      this._server.once('error', rejectListen)
      this._server.listen(this.preferredPort || 0, '127.0.0.1', () => {
        this._server.removeListener('error', rejectListen)
        const addr = this._server.address()
        this.port = typeof addr === 'object' && addr ? addr.port : this.preferredPort
        resolveListen()
      })
    })
    return this.port
  }

  #nextSeq() {
    const s = this._seq
    this._seq = (this._seq + 1) >>> 0
    if (this._seq === 0) this._seq = 1
    return s
  }

  #broadcast(pkt) {
    for (const cli of this._clients) {
      try { cli.sendBinary(pkt) } catch {}
    }
  }

  #sendCaptureError(message, target = null) {
    this.captureError = message
    const pkt = buildCtrlJsonPacket(this.#nextSeq(), { type: 'capture_error', message })
    if (target) {
      try { target.sendBinary(pkt) } catch {}
    } else {
      this.#broadcast(pkt)
    }
  }

  #handleControl(ws, msg) {
    if (msg.type === 'hello') {
      ws.sendBinary(buildCtrlJsonPacket(this.#nextSeq(), {
        type: 'hello_ack',
        width: this.width,
        height: this.height,
        fps: this.fps,
        backend: this.backend,
      }))
      ws.sendBinary(buildCursorPosPacket({ seq: this.#nextSeq(), x: 0.5, y: 0.5, cursorSeq: 1, visible: true }))
      if (this.source === 'synthetic') {
        ws.sendBinary(buildCtrlJsonPacket(this.#nextSeq(), {
          type: 'codec_switch',
          profile: 'h264_sw',
          codec: 'h264',
          hw: false,
          width: this.width,
          height: this.height,
          fps: this.fps,
        }))
        this.#ensureSyntheticCapture()
        return
      }
      if (!this.ffmpegBin) {
        this.#sendCaptureError(buildUnavailableGuidance(this.platform, this.unavailableReason), ws)
        return
      }
      ws.sendBinary(buildCtrlJsonPacket(this.#nextSeq(), {
        type: 'codec_switch',
        profile: this.activeProfile,
        codec: 'h264',
        hw: this.activeProfile.endsWith('_hw'),
        width: this.width,
        height: this.height,
        fps: this.fps,
      }))
      this.#ensureFfmpegCapture()
      return
    }
    if (msg.type === 'request_keyframe') {
      if (this.source === 'synthetic') {
        this.#emitSyntheticKeyframe()
      }
      return
    }
    if (msg.type === 'set_bitrate') {
      const kbps = Math.max(500, Math.min(20000, Number(msg.kbps) || this.bitrateKbps))
      this.bitrateKbps = kbps
      return
    }
    if (msg.type === 'input') {
      this.#injectInput(msg)
    }
  }

  #emitSyntheticKeyframe() {
    // Minimal valid-shape Annex-B SPS + PPS + IDR placeholder for protocol tests
    const sps = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xe0, 0x1f])
    const pps = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80])
    const idr = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00])
    const data = Buffer.concat([sps, pps, idr])
    this.#broadcast(buildVideoFramePacket({
      seq: this.#nextSeq(),
      codecId: CODEC_ID.h264,
      keyframe: true,
      hasConfig: true,
      ptsMs: Date.now() - this._startedAt,
      data,
    }))
  }

  #ensureSyntheticCapture() {
    if (this._syntheticTimer) return
    this.#emitSyntheticKeyframe()
    this._syntheticTimer = setInterval(() => {
      if (this._clients.size === 0) return
      this.#emitSyntheticKeyframe()
    }, Math.max(40, Math.round(1000 / this.fps)))
    this._syntheticTimer.unref?.()
  }

  #buildFfmpegArgs(useHw) {
    const fpsStr = String(this.fps)
    const bitrate = `${this.bitrateKbps}k`
    const gop = String(Math.max(1, this.fps))
    const commonOut = [
      '-pix_fmt', 'yuv420p',
      '-vf', 'scale=trunc(iw/2)*2:trunc(ih/2)*2',
      '-g', gop,
      '-bf', '0',
      '-b:v', bitrate,
      '-maxrate', bitrate,
      '-bufsize', `${Math.round(this.bitrateKbps * 1.5)}k`,
      '-f', 'h264',
      'pipe:1',
    ]

    if (this.platform === 'darwin') {
      const screenIdx = detectMacAvfoundationScreenIndex(this.ffmpegBin)
      const enc = useHw
        ? ['-c:v', 'h264_videotoolbox', '-realtime', '1', '-allow_sw', '1']
        : ['-c:v', 'libx264', '-preset', 'ultrafast', '-tune', 'zerolatency']
      return [
        '-hide_banner', '-loglevel', 'warning',
        '-f', 'avfoundation',
        '-capture_cursor', '0',
        '-framerate', fpsStr,
        '-i', `${screenIdx}:none`,
        ...enc,
        ...commonOut,
      ]
    }
    if (this.platform === 'win32') {
      const enc = useHw
        ? ['-c:v', 'h264_mf']
        : ['-c:v', 'libx264', '-preset', 'ultrafast', '-tune', 'zerolatency']
      return [
        '-hide_banner', '-loglevel', 'warning',
        '-f', 'gdigrab',
        '-draw_mouse', '0',
        '-framerate', fpsStr,
        '-i', 'desktop',
        ...enc,
        ...commonOut,
      ]
    }
    const disp = this.display || process.env.DISPLAY || ':0'
    return [
      '-hide_banner', '-loglevel', 'warning',
      '-f', 'x11grab',
      '-draw_mouse', '0',
      '-framerate', fpsStr,
      '-i', disp,
      '-c:v', 'libx264', '-preset', 'ultrafast', '-tune', 'zerolatency',
      ...commonOut,
    ]
  }

  #ensureFfmpegCapture() {
    if (this._ffmpeg || this._closed || !this.ffmpegBin) return
    const useHw = this.platform === 'darwin' && this._encoderAttempt === 0
    const args = this.#buildFfmpegArgs(useHw)
    const splitter = new AnnexBSplitter()
    let stderrTail = ''
    let gotAnyFrame = false

    const proc = spawn(this.ffmpegBin, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    })
    this._ffmpeg = proc

    proc.stdout.on('data', (chunk) => {
      const frames = splitter.push(chunk)
      for (const f of frames) {
        gotAnyFrame = true
        this.captureError = ''
        this.#broadcast(buildVideoFramePacket({
          seq: this.#nextSeq(),
          codecId: CODEC_ID.h264,
          keyframe: f.keyframe,
          hasConfig: f.hasConfig,
          ptsMs: Date.now() - this._startedAt,
          data: f.data,
        }))
      }
    })

    proc.stderr.on('data', (chunk) => {
      const text = String(chunk)
      stderrTail = `${stderrTail}${text}`.slice(-1200)
      const sizeMatch = /Stream #0:0.*Video:.*?,\s*(\d{3,5})x(\d{3,5})/i.exec(text)
      if (sizeMatch) {
        this.width = Number(sizeMatch[1]) & ~1
        this.height = Number(sizeMatch[2]) & ~1
      }
    })

    proc.on('exit', (code) => {
      if (this._ffmpeg === proc) this._ffmpeg = null
      if (this._closed || this._clients.size === 0) return
      if (!gotAnyFrame && useHw && this._encoderAttempt === 0) {
        this._encoderAttempt = 1
        this.activeProfile = 'h264_sw'
        this.#broadcast(buildCtrlJsonPacket(this.#nextSeq(), {
          type: 'codec_switch',
          profile: 'h264_sw',
          codec: 'h264',
          hw: false,
          width: this.width,
          height: this.height,
          fps: this.fps,
        }))
        this.#ensureFfmpegCapture()
        return
      }
      const errSummary = stderrTail.trim().split(/\r?\n/).slice(-3).join(' ').trim()
      const hint = this.platform === 'darwin' && /permission|not authorized|cannot open|input\/output/i.test(errSummary)
        ? '请在 Mac「系统设置 → 隐私与安全性 → 录屏与系统录音」中开启 DeepSeek Harness / 终端权限'
        : `主屏幕采集流已中断 (ffmpeg exit ${code})${errSummary ? `: ${errSummary}` : ''}`
      this.#sendCaptureError(hint)
    })
  }

  #injectInput(msg) {
    const kind = String(msg.kind || '')
    const px = Math.round(Math.max(0, Math.min(1, Number(msg.x) || 0)) * this.width)
    const py = Math.round(Math.max(0, Math.min(1, Number(msg.y) || 0)) * this.height)
    if (this.platform === 'linux') {
      const env = { ...process.env, ...(this.display ? { DISPLAY: this.display } : {}) }
      if (kind === 'move') {
        spawn('xdotool', ['mousemove', String(px), String(py)], { env, stdio: 'ignore' }).unref?.()
      } else if (kind === 'click' || kind === 'down') {
        const btn = String(msg.button === 3 ? 3 : (msg.button === 2 ? 2 : 1))
        spawn('xdotool', ['mousemove', String(px), String(py), 'click', btn], { env, stdio: 'ignore' }).unref?.()
      } else if (kind === 'wheel') {
        const btn = Number(msg.deltaY) < 0 ? '4' : '5'
        spawn('xdotool', ['click', btn], { env, stdio: 'ignore' }).unref?.()
      } else if (kind === 'text' && msg.text) {
        spawn('xdotool', ['type', '--delay', '0', '--', String(msg.text)], { env, stdio: 'ignore' }).unref?.()
      }
    } else if (this.platform === 'darwin') {
      // Best-effort macOS input injection via python3 Quartz or osascript
      if (kind === 'text' && msg.text) {
        const safe = String(msg.text).replace(/\\/g, '\\\\').replace(/"/g, '\\"')
        spawn('osascript', ['-e', `tell application "System Events" to keystroke "${safe}"`], { stdio: 'ignore' }).unref?.()
      }
    } else if (this.platform === 'win32') {
      if (kind === 'move' || kind === 'click') {
        const clickCode = kind === 'click'
          ? (msg.button === 3 ? '[U]::mouse_event(8,0,0,0,0);[U]::mouse_event(16,0,0,0,0);' : '[U]::mouse_event(2,0,0,0,0);[U]::mouse_event(4,0,0,0,0);')
          : ''
        const ps = `Add-Type -MemberDefinition '[DllImport("user32.dll")]public static extern bool SetCursorPos(int X,int Y);[DllImport("user32.dll")]public static extern void mouse_event(uint f,uint x,uint y,uint d,UIntPtr e);' -Name U -Namespace W; [W.U]::SetCursorPos(${px},${py}); ${clickCode.replace(/\[U\]/g, '[W.U]')}`
        spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true, stdio: 'ignore' }).unref?.()
      }
    }
  }

  #stopCapture() {
    if (this._syntheticTimer) {
      clearInterval(this._syntheticTimer)
      this._syntheticTimer = null
    }
    if (this._ffmpeg) {
      const p = this._ffmpeg
      this._ffmpeg = null
      try { p.kill('SIGTERM') } catch {}
    }
  }

  async stop() {
    this._closed = true
    this.#stopCapture()
    for (const cli of this._clients) {
      try { cli.close(1000, 'shutdown') } catch {}
    }
    this._clients.clear()
    if (this._server) {
      const srv = this._server
      this._server = null
      await new Promise((r) => srv.close(() => r()))
    }
  }
}
