/**
 * 跨平台（Linux / macOS / Windows）零依赖宿主机 Agent 桥接核心（Node.js >= 20 ESM）。
 *
 * 复用在两个宿主形态中：
 *   1. `dsh- bot/modules/remote/src/proxy.mjs`（已有 DSH 的电脑，挂载同一 127.0.0.1:44691 代理）；
 *   2. `quayremote/src/agent-host-cli.mjs`（未装 DSH 的电脑，独立零依赖宿主机代理）。
 *
 * 仅在 E2EE 已解密/已认证会话内部处理 `/__agent/*` 命名空间：
 *   - GET  /__agent/capabilities
 *   - POST /__agent/antigravity/rpc/<service>/<method>
 *   - WSS  /__agent/antigravity/stream?cascadeId=...&appDataDir=...
 *   - WSS  /__agent/codex/rpc
 *   - POST /__agent/fs/dirs | /mkdir | /list | /read | /upload
 *   - WSS  /__agent/pty?cols=...&rows=...&cwd=...
 *
 * 安全约束：
 *   - Antigravity CSRF Token 与 Codex 本地控制通道仅在宿主机本地使用，永不出宿主机；
 *   - 不接受客户端经网络覆盖可执行路径或环境变量（仅读宿主机本地配置/环境变量）；
 *   - 绝不自动重启/杀掉已在运行的共享 Codex 守护进程；
 *   - 网关模式不做 Antigravity SSH ACP 降级（无 language_server 时直接返回 503）。
 */
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { execFile, spawn } from 'node:child_process'
import { promisify } from 'node:util'
import {
  createReadStream,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { gunzipSync } from 'node:zlib'
import { FrameParser, OPCODE, acceptKey, encodeFrame } from './ws.mjs'
import { getHostSystemInfo } from './host-system.mjs'
import { createHermesBridge } from './hermes-bridge.mjs'

export const AGENT_PREFIX = '/__agent'
export const REMOTE_LS_WORKSPACE_ID = 'agy-hub-ssh'
const LS_API_SERVER_URL = 'https://generativelanguage.googleapis.com'
const LS_CLOUD_CODE_ENDPOINT = 'https://daily-cloudcode-pa.googleapis.com'
const MAX_READ_FILE_BYTES = 32 * 1024 * 1024
const MAX_UPLOAD_BYTES = 32 * 1024 * 1024

const ALLOWED_ANTIGRAVITY_SERVICES = [
  'exa.language_server_pb.LanguageServerService/',
  'product.v1.ConversationService/',
]

const FRAME_DATA = 1
const FRAME_CONTROL = 2

export function discoveryFileNameFor(workspaceId = REMOTE_LS_WORKSPACE_ID) {
  const hex = createHash('sha256').update(String(workspaceId), 'utf8').digest('hex')
  return `ls_${hex.slice(0, 16)}.json`
}

export function isValidAppDataDir(name) {
  return typeof name === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(name) && !name.includes('..')
}

export function pathToFileUri(fsPath, platform = process.platform) {
  const raw = String(fsPath || '').trim()
  if (!raw) return ''
  if (raw.startsWith('file://')) return raw
  if (platform === 'win32' || /^[A-Za-z]:[\\/]/.test(raw)) {
    const normalized = raw.replace(/\\/g, '/')
    return `file:///${normalized.replace(/^\/+/, '')}`
  }
  return `file://${raw.startsWith('/') ? raw : `/${raw}`}`
}

export function fileUriToPath(uri, platform = process.platform) {
  const raw = String(uri || '').trim()
  if (!raw.startsWith('file://')) return raw
  let stripped = raw.slice('file://'.length)
  if ((platform === 'win32' || /^\/[A-Za-z]:\//.test(stripped)) && stripped.startsWith('/')) {
    stripped = stripped.slice(1)
  }
  return platform === 'win32' ? stripped.replace(/\//g, '\\') : stripped
}

export function resolveSafeFsPath(rawPath, homeDir = os.homedir(), platform = process.platform) {
  const s = String(rawPath ?? '').trim()
  if (s.includes('\0')) {
    throw new Error('路径包含非法空字节')
  }
  if (!s || s === '~') return path.resolve(homeDir)
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.resolve(homeDir, s.slice(2))
  }
  if (platform === 'win32' && (s === '/' || s === '__drives__')) {
    return '__drives__'
  }
  return path.resolve(s)
}

function listWindowsDrives() {
  const drives = []
  for (let code = 65; code <= 90; code += 1) {
    const letter = String.fromCharCode(code)
    const root = `${letter}:\\`
    try {
      if (existsSync(root)) drives.push({ name: root, path: root, isDir: true, hidden: false, sizeBytes: 0 })
    } catch {}
  }
  return drives
}

const execFileAsync = promisify(execFile)

function isPidAlive(pid) {
  const n = Number(pid)
  if (!Number.isInteger(n) || n <= 0) return false
  try {
    process.kill(n, 0)
    return true
  } catch (err) {
    // Windows/POSIX 下权限不足 EPERM 代表进程仍在运行
    return err?.code === 'EPERM'
  }
}

function readPidFile(filePath) {
  try {
    if (!existsSync(filePath)) return 0
    const raw = readFileSync(filePath, 'utf8').trim()
    if (!raw) return 0
    if (/^\d+$/.test(raw)) return Number(raw)
    const parsed = JSON.parse(raw)
    const pid = Number(parsed?.pid || 0)
    return Number.isInteger(pid) && pid > 0 ? pid : 0
  } catch {
    return 0
  }
}

function probeUnixSocketConnectable(socketPath, timeoutMs = 400) {
  return new Promise((resolve) => {
    let settled = false
    const sock = net.connect({ path: socketPath })
    const done = (ok) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { sock.destroy() } catch {}
      resolve(ok)
    }
    const timer = setTimeout(() => done(false), timeoutMs)
    sock.once('connect', () => done(true))
    sock.once('error', () => done(false))
  })
}

function candidateCodexUserDataDirs(homeDir, platform) {
  if (platform === 'darwin') {
    return [
      path.join(homeDir, 'Library', 'Application Support', 'Codex'),
      path.join(homeDir, 'Library', 'Application Support', 'Codex (Beta)'),
    ]
  }
  if (platform === 'win32') {
    const appData = process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming')
    return [
      path.join(appData, 'Codex'),
      path.join(appData, 'Codex (Beta)'),
    ]
  }
  const configHome = process.env.XDG_CONFIG_HOME || path.join(homeDir, '.config')
  return [
    path.join(configHome, 'Codex'),
    path.join(configHome, 'Codex (Beta)'),
  ]
}

function hasAliveCodexSingletonLock(homeDir, platform) {
  if (platform === 'win32') return false
  for (const dir of candidateCodexUserDataDirs(homeDir, platform)) {
    const lockPath = path.join(dir, 'SingletonLock')
    try {
      const target = readlinkSync(lockPath)
      const match = /-(\d+)$/.exec(target)
      if (match && isPidAlive(Number(match[1]))) return true
    } catch {}
  }
  return false
}

export function parseCodexProcessTable(stdout, platform = process.platform) {
  const text = String(stdout || '')
  let desktopRunning = false
  let daemonRunning = false
  if (!text.trim()) return { desktopRunning, daemonRunning }

  if (platform === 'win32') {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line) continue
      const match = /^"([^"]+)"/.exec(line)
      const imageName = (match ? match[1] : line.split(',')[0] || '').trim().toLowerCase()
      if (imageName === 'codex.exe' || imageName === 'chatgpt.exe') {
        desktopRunning = true
      } else if (imageName === 'codex-cli.exe') {
        daemonRunning = true
      }
    }
    return { desktopRunning, daemonRunning }
  }

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    // 排除浏览器扩展 host、Electron 辅助进程与临时探测命令自身
    if (/ChatGPT for Chrome|extension-host|--type=|app-server\s+(?:proxy|daemon\s+(?:status|version|start|stop|restart))/i.test(line)) {
      continue
    }
    if (/(?:\/(?:ChatGPT|Codex)\.app\/Contents\/MacOS\/(?:ChatGPT|Codex))(?:\s|$)/i.test(line)) {
      desktopRunning = true
      continue
    }
    if (/(?:^|\s|\/)codex(?:\s+-\S+(?:\s+\S+)?)*\s+app-server(?:\s|$)/i.test(line)) {
      daemonRunning = true
    }
  }
  return { desktopRunning, daemonRunning }
}

async function detectRunningCodexProcesses(platform) {
  try {
    if (platform === 'win32') {
      const { stdout } = await execFileAsync('tasklist', ['/FO', 'CSV', '/NH'], {
        timeout: 1_500,
        windowsHide: true,
        maxBuffer: 2 * 1024 * 1024,
      })
      return parseCodexProcessTable(stdout, platform)
    }
    const { stdout } = await execFileAsync('ps', ['-axo', 'pid=,comm=,args='], {
      timeout: 1_500,
      maxBuffer: 2 * 1024 * 1024,
    })
    return parseCodexProcessTable(stdout, platform)
  } catch {
    return { desktopRunning: false, daemonRunning: false }
  }
}

function httpGetOk(urlStr, timeoutMs = 2_000) {
  return new Promise((resolve) => {
    const req = http.get(urlStr, { timeout: timeoutMs }, (res) => {
      res.resume()
      resolve(res.statusCode >= 200 && res.statusCode < 300)
    })
    req.on('timeout', () => {
      req.destroy()
      resolve(false)
    })
    req.on('error', () => resolve(false))
  })
}

function encodeConnectEnvelope(payloadJson, flags = 0) {
  const body = Buffer.from(payloadJson, 'utf8')
  const out = Buffer.allocUnsafe(5 + body.length)
  out[0] = flags & 0xff
  out.writeUInt32BE(body.length, 1)
  body.copy(out, 5)
  return out
}

class ConnectStreamParser {
  constructor() {
    this.buf = Buffer.alloc(0)
  }

  push(chunk) {
    this.buf = this.buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.buf, chunk])
    const frames = []
    while (this.buf.length >= 5) {
      const flags = this.buf[0]
      const len = this.buf.readUInt32BE(1)
      if (len > 32 * 1024 * 1024) {
        throw new Error(`Connect 信封长度异常: ${len}`)
      }
      if (this.buf.length < 5 + len) break
      let raw = this.buf.subarray(5, 5 + len)
      this.buf = this.buf.subarray(5 + len)
      if ((flags & 0x01) !== 0 && raw.length > 0) {
        raw = gunzipSync(raw)
      }
      const text = raw.toString('utf8').trim()
      let json = {}
      if (text) {
        try { json = JSON.parse(text) } catch { json = {} }
      }
      frames.push({ flags, isEndStream: (flags & 0x02) !== 0, json })
    }
    return frames
  }
}

function candidateAntigravityBinaries(homeDir, platform) {
  const envBin = String(process.env.QUAY_ANTIGRAVITY_LS_BIN || '').trim()
  const out = []
  if (envBin) out.push(envBin)
  if (platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local')
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files'
    out.push(
      path.join(localAppData, 'Programs', 'Antigravity', 'resources', 'bin', 'language_server.exe'),
      path.join(programFiles, 'Antigravity', 'resources', 'bin', 'language_server.exe'),
    )
    const hubDir = path.join(homeDir, '.antigravity-hub-server', 'bin')
    if (existsSync(hubDir)) {
      for (const entry of readdirSync(hubDir)) {
        out.push(path.join(hubDir, entry, 'language_server.exe'))
      }
    }
    return out
  }
  if (platform === 'darwin') {
    out.push(
      '/Applications/Antigravity.app/Contents/Resources/bin/language_server',
      path.join(homeDir, 'Applications', 'Antigravity.app', 'Contents', 'Resources', 'bin', 'language_server'),
    )
  } else {
    try {
      for (const entry of readdirSync('/opt')) {
        if (/^antigravity/i.test(entry)) {
          out.push(path.join('/opt', entry, 'resources', 'bin', 'language_server'))
        }
      }
    } catch {}
  }
  const hubDir = path.join(homeDir, '.antigravity-hub-server', 'bin')
  if (existsSync(hubDir)) {
    try {
      for (const entry of readdirSync(hubDir)) {
        out.push(path.join(hubDir, entry, 'language_server'))
      }
    } catch {}
  }
  return out
}

export function candidateCodexBinaries(homeDir, platform) {
  const envBin = String(process.env.QUAY_CODEX_BIN || '').trim()
  const out = []
  if (envBin) out.push(envBin)
  const p = platform === 'win32' ? path.win32 : path.posix
  if (platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || p.join(homeDir, 'AppData', 'Local')
    const appData = process.env.APPDATA || p.join(homeDir, 'AppData', 'Roaming')
    out.push(
      p.join(localAppData, 'Programs', 'ChatGPT', 'resources', 'codex.exe'),
      p.join(homeDir, '.local', 'bin', 'codex.exe'),
      p.join(appData, 'npm', 'codex.cmd'),
      'codex.exe',
      'codex',
    )
    return out
  }
  if (platform === 'darwin') {
    out.push(
      // 新版 ChatGPT/Codex 桌面端把 CLI 打包为独立的 CodexCLI.app。
      '/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex',
      p.join(homeDir, 'Applications', 'ChatGPT.app', 'Contents', 'Resources', 'codex-cli', 'CodexCLI.app', 'Contents', 'MacOS', 'codex'),
      '/Applications/ChatGPT.app/Contents/Resources/codex',
      '/Applications/Codex.app/Contents/Resources/codex',
      '/opt/homebrew/bin/codex',
      '/usr/local/bin/codex',
    )
  } else {
    out.push(
      '/usr/lib/chatgpt/resources/codex',
      '/opt/ChatGPT/resources/codex',
      '/usr/local/bin/codex',
      '/usr/bin/codex',
    )
  }
  out.push(
    p.join(homeDir, '.local', 'bin', 'codex'),
    p.join(homeDir, '.npm-global', 'bin', 'codex'),
    'codex',
  )
  return out
}

function findFirstExistingBinary(candidates) {
  for (const cand of candidates) {
    if (!cand) continue
    if (!cand.includes('/') && !cand.includes('\\')) {
      const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean)
      for (const dir of pathDirs) {
        const full = path.join(dir, cand)
        try {
          if (existsSync(full) && statSync(full).isFile()) return full
        } catch {}
      }
      continue
    }
    try {
      if (existsSync(cand) && statSync(cand).isFile()) return cand
    } catch {}
  }
  return ''
}

/**
 * 通过 Unix Domain Socket 或本地 TCP 完成 RFC 6455 WebSocket 握手（零依赖）。
 */
function connectLocalWebSocket({ socketPath = null, host = '127.0.0.1', port = 0, wsPath = '/rpc', headers = {}, timeoutMs = 8_000 }) {
  return new Promise((resolve, reject) => {
    const sock = socketPath ? net.connect({ path: socketPath }) : net.connect({ host, port })
    sock.setNoDelay?.(true)
    const wsKey = randomBytes(16).toString('base64')
    const expectedAccept = acceptKey(wsKey)
    let settled = false
    let headerBuf = Buffer.alloc(0)

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try { sock.destroy() } catch {}
      reject(new Error('local websocket handshake timeout'))
    }, timeoutMs)

    const fail = (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { sock.destroy() } catch {}
      reject(err instanceof Error ? err : new Error(String(err)))
    }

    sock.once('error', fail)
    sock.once('close', () => fail(new Error('local websocket closed before upgrade')))
    sock.once('connect', () => {
      const lines = [
        `GET ${wsPath} HTTP/1.1`,
        `Host: ${headers.Host || headers.host || (socketPath ? 'codex-app-server' : `${host}:${port}`)}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
      ]
      for (const [k, v] of Object.entries(headers)) {
        const lower = k.toLowerCase()
        if (lower === 'host' || lower === 'upgrade' || lower === 'connection' || lower.startsWith('sec-websocket-')) continue
        lines.push(`${k}: ${v}`)
      }
      lines.push('', '')
      sock.write(lines.join('\r\n'))
    })

    const onData = (chunk) => {
      headerBuf = headerBuf.length === 0 ? Buffer.from(chunk) : Buffer.concat([headerBuf, chunk])
      const sep = headerBuf.indexOf('\r\n\r\n')
      if (sep < 0) {
        if (headerBuf.length > 16 * 1024) fail(new Error('local websocket header too large'))
        return
      }
      sock.off('data', onData)
      const headText = headerBuf.subarray(0, sep).toString('latin1')
      const leftover = headerBuf.subarray(sep + 4)
      const firstLine = headText.split('\r\n')[0] || ''
      if (!/^HTTP\/1\.1\s+101\b/i.test(firstLine)) {
        return fail(new Error(`local websocket upgrade rejected: ${firstLine}`))
      }
      const acceptMatch = headText.match(/^sec-websocket-accept:\s*([^\r\n]+)/im)
      if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
        return fail(new Error('local websocket invalid accept key'))
      }
      settled = true
      clearTimeout(timer)
      resolve({ socket: sock, leftover })
    }
    sock.on('data', onData)
  })
}

export function createAgentBridge({
  homeDir = os.homedir(),
  platform = process.platform,
  dshAvailable = () => false,
  logger = console,
  discoverAntigravityOverride = null,
  codexConnectOverride = null,
  codexStatusOverride = null,
  codexProcessDetectorOverride = null,
  screenCapabilities = null,
  hermesHome = '',
  hermesPort = 0,
  discoverHermesOverride = null,
  hermesBridge = null,
} = {}) {
  const localHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 32, maxFreeSockets: 8, keepAliveMsecs: 60_000 })
  const agyCache = new Map() // appDataDir -> { pid, httpPort, csrfToken, lsVersion, transportMode }
  const agyHubRescanAt = new Map() // appDataDir -> last hub_*.json rescan timestamp while on PERSISTENT_LS
  const HUB_RESCAN_INTERVAL_MS = 5_000
  const codexHome = process.env.CODEX_HOME ? path.resolve(process.env.CODEX_HOME) : path.join(homeDir, '.codex')
  const codexSpawnEnv = () => ({ ...process.env, CODEX_HOME: codexHome })
  const hermes = hermesBridge || createHermesBridge({
    osHomeDir: homeDir,
    hermesHome,
    hermesPort,
    platform,
    logger,
    discoverHermesOverride,
  })

  async function readDiscoveryFile(filePath, transportMode) {
    try {
      if (!existsSync(filePath)) return null
      const parsed = JSON.parse(readFileSync(filePath, 'utf8'))
      const pid = Number(parsed.pid || 0)
      const httpPort = Number(parsed.httpPort || 0)
      const csrfToken = String(parsed.csrfToken || '').trim()
      if (!httpPort || !csrfToken || !isPidAlive(pid)) return null
      const healthy = await httpGetOk(`http://127.0.0.1:${httpPort}/healthz`, 2_000)
      if (!healthy) return null
      return {
        pid,
        httpPort,
        csrfToken,
        lsVersion: String(parsed.lsVersion || ''),
        transportMode,
      }
    } catch {
      return null
    }
  }

  async function findLiveDesktopHub(daemonDir) {
    try {
      const hubFiles = readdirSync(daemonDir)
        .filter((f) => f.startsWith('hub_') && f.endsWith('.json'))
        .map((f) => {
          const full = path.join(daemonDir, f)
          let mtime = 0
          try { mtime = statSync(full).mtimeMs } catch {}
          return { full, mtime }
        })
        .sort((a, b) => b.mtime - a.mtime)
      for (const item of hubFiles) {
        const hit = await readDiscoveryFile(item.full, 'DESKTOP_HUB')
        if (hit) return hit
      }
    } catch {}
    return null
  }

  async function discoverAntigravity(appDataDir = 'antigravity', { forceRefresh = false, allowLaunch = true } = {}) {
    if (typeof discoverAntigravityOverride === 'function') {
      return discoverAntigravityOverride(appDataDir, { forceRefresh, allowLaunch })
    }
    const cleanDir = isValidAppDataDir(appDataDir) ? appDataDir : 'antigravity'
    const daemonDir = path.join(homeDir, '.gemini', cleanDir, 'daemon')
    if (!forceRefresh && agyCache.has(cleanDir)) {
      const cached = agyCache.get(cleanDir)
      // 若当前缓存的是常驻 PERSISTENT_LS，周期探测是否新启动了桌面 Hub 并无感切回，避免长期脱离桌面端实时会话
      if (cached.transportMode === 'PERSISTENT_LS') {
        const now = Date.now()
        const lastScan = agyHubRescanAt.get(cleanDir) || 0
        if (now - lastScan >= HUB_RESCAN_INTERVAL_MS) {
          agyHubRescanAt.set(cleanDir, now)
          const liveHub = await findLiveDesktopHub(daemonDir)
          if (liveHub) {
            agyCache.set(cleanDir, liveHub)
            return liveHub
          }
        }
      }
      if (isPidAlive(cached.pid) && await httpGetOk(`http://127.0.0.1:${cached.httpPort}/healthz`, 1_500)) {
        return cached
      }
      agyCache.delete(cleanDir)
    }

    mkdirSync(daemonDir, { recursive: true })

    // 优先级 1：运行中的桌面 Hub（按修改时间从新到旧）
    const liveHub = await findLiveDesktopHub(daemonDir)
    if (liveHub) {
      agyCache.set(cleanDir, liveHub)
      return liveHub
    }

    // 优先级 2：复用常驻 SSH/Gateway language_server
    const discFile = path.join(daemonDir, discoveryFileNameFor(REMOTE_LS_WORKSPACE_ID))
    const reusedLs = await readDiscoveryFile(discFile, 'PERSISTENT_LS')
    if (reusedLs) {
      agyCache.set(cleanDir, reusedLs)
      return reusedLs
    }

    if (!allowLaunch) return null

    // 优先级 3：定位 language_server(.exe) 并常驻拉起
    const lsBin = findFirstExistingBinary(candidateAntigravityBinaries(homeDir, platform))
    if (!lsBin) {
      const err = new Error('远端宿主机未安装 Antigravity 桌面版 language_server')
      err.code = 'LANGUAGE_SERVER_NOT_FOUND'
      throw err
    }
    const csrf = randomUUID()
    const args = [
      '--standalone',
      '--override_ide_name', 'antigravity',
      '--subclient_type', 'hub',
      '--override_user_agent_name', 'antigravity',
      '--http_server_port', '0',
      '--https_server_port', '0',
      '--csrf_token', csrf,
      '--app_data_dir', cleanDir,
      '--api_server_url', LS_API_SERVER_URL,
      '--cloud_code_endpoint', LS_CLOUD_CODE_ENDPOINT,
      '--enable_sidecars',
      '--persistent_mode',
      '--workspace_id', REMOTE_LS_WORKSPACE_ID,
    ]
    const child = spawn(lsBin, args, {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    })
    child.unref()

    for (let i = 0; i < 40; i += 1) {
      await new Promise((r) => setTimeout(r, 500))
      const started = await readDiscoveryFile(discFile, 'PERSISTENT_LS')
      if (started) {
        agyCache.set(cleanDir, started)
        return started
      }
    }
    throw new Error('宿主机 Antigravity language_server 启动超时')
  }

  function listCodexControlSockets() {
    if (platform === 'win32') return []
    const dir = path.join(codexHome, 'app-server-control')
    if (!existsSync(dir)) return []
    try {
      return readdirSync(dir)
        .filter((f) => f.endsWith('.sock') || f.startsWith('control'))
        .map((f) => {
          const full = path.join(dir, f)
          let mtime = 0
          let isSock = false
          try {
            const st = statSync(full)
            mtime = st.mtimeMs
            isSock = st.isSocket()
          } catch {}
          return { full, mtime, isSock }
        })
        .filter((x) => x.isSock)
        .sort((a, b) => b.mtime - a.mtime)
        .map((x) => x.full)
    } catch {
      return []
    }
  }

  async function probeCodexStatus() {
    if (typeof codexStatusOverride === 'function') return codexStatusOverride()
    const bin = findFirstExistingBinary(candidateCodexBinaries(homeDir, platform))
    const sockets = listCodexControlSockets()
    let liveSocket = ''
    for (const sockPath of sockets) {
      if (await probeUnixSocketConnectable(sockPath)) {
        liveSocket = sockPath
        break
      }
    }

    const pidDaemonAlive = [
      path.join(codexHome, 'app-server-daemon', 'app-server.pid'),
      path.join(codexHome, 'app-server-daemon', 'daemon.pid'),
      path.join(codexHome, 'app-server-control', 'app-server-control.sock.pid'),
    ].some((pidFile) => isPidAlive(readPidFile(pidFile)))

    const singletonAlive = hasAliveCodexSingletonLock(homeDir, platform)
    const procState = typeof codexProcessDetectorOverride === 'function'
      ? await codexProcessDetectorOverride(platform)
      : (liveSocket && singletonAlive)
        ? { desktopRunning: true, daemonRunning: true }
        : await detectRunningCodexProcesses(platform)

    const desktopRunning = Boolean(singletonAlive || procState?.desktopRunning)
    const daemonRunning = Boolean(liveSocket || pidDaemonAlive || procState?.daemonRunning)
    const running = Boolean(desktopRunning || daemonRunning)
    const daemonReused = Boolean(liveSocket || pidDaemonAlive)
    const installed = Boolean(bin)
    const transportMode = daemonReused
      ? 'DESKTOP_SHARED_PROXY'
      : (running || installed)
        ? 'CODEX_APP_SERVER'
        : 'UNAVAILABLE'

    return {
      available: Boolean(running || installed),
      running,
      desktopRunning,
      daemonRunning,
      installed,
      transportMode,
      daemonReused,
      socketPath: liveSocket,
      binary: bin,
    }
  }

  async function connectExistingCodexSocket() {
    for (const sockPath of listCodexControlSockets()) {
      try {
        const { socket, leftover } = await connectLocalWebSocket({
          socketPath: sockPath,
          wsPath: '/rpc',
          headers: { Host: 'codex-app-server' },
          timeoutMs: 4_000,
        })
        return { kind: 'ws_socket', socket, leftover, daemonReused: true }
      } catch {}
    }
    return null
  }

  function connectCodexViaProxy(codexBin) {
    const proxyProc = spawn(codexBin, ['app-server', 'proxy'], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: codexSpawnEnv(),
      windowsHide: true,
      shell: platform === 'win32' && codexBin.toLowerCase().endsWith('.cmd'),
    })
    const wsKey = randomBytes(16).toString('base64')
    const expectedAccept = acceptKey(wsKey)

    const upgradeReq = [
      'GET /rpc HTTP/1.1',
      'Host: codex-app-server',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Key: ${wsKey}`,
      'Sec-WebSocket-Version: 13',
      '',
      '',
    ].join('\r\n')

    return new Promise((resolve, reject) => {
      let settled = false
      let buf = Buffer.alloc(0)
      let errText = ''
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        try { proxyProc.kill() } catch {}
        reject(new Error(`codex app-server proxy 握手超时${errText ? `: ${errText.slice(-200)}` : ''}`))
      }, 12_000)

      proxyProc.stderr?.on('data', (c) => {
        errText += c.toString('utf8')
        if (errText.length > 2048) errText = errText.slice(-2048)
      })
      proxyProc.once('error', (e) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        reject(e)
      })
      proxyProc.once('exit', (code) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        reject(new Error(`codex app-server proxy 提前退出 (${code})${errText ? `: ${errText.trim()}` : ''}`))
      })

      const onStdout = (chunk) => {
        buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk])
        // 兼容可能前置的 HTTP/1.1 101 响应头
        const httpIdx = buf.indexOf('HTTP/1.1 ')
        if (httpIdx < 0) return
        const sliced = httpIdx > 0 ? buf.subarray(httpIdx) : buf
        const sep = sliced.indexOf('\r\n\r\n')
        if (sep < 0) return
        proxyProc.stdout.off('data', onStdout)
        const headText = sliced.subarray(0, sep).toString('latin1')
        const leftover = sliced.subarray(sep + 4)
        const firstLine = headText.split('\r\n')[0] || ''
        if (!/^HTTP\/1\.1\s+101\b/i.test(firstLine)) {
          settled = true
          clearTimeout(timer)
          try { proxyProc.kill() } catch {}
          return reject(new Error(`codex proxy upgrade rejected: ${firstLine}`))
        }
        const acceptMatch = headText.match(/^sec-websocket-accept:\s*([^\r\n]+)/im)
        if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
          settled = true
          clearTimeout(timer)
          try { proxyProc.kill() } catch {}
          return reject(new Error('codex proxy invalid accept key'))
        }
        settled = true
        clearTimeout(timer)
        resolve({ kind: 'stdio_ws', proc: proxyProc, leftover, daemonReused: true })
      }
      proxyProc.stdout.on('data', onStdout)
      proxyProc.stdin.write(upgradeReq)
    })
  }

  /** 新版桌面端使用私有 stdio 管道时不暴露控制 socket，此时启动 CLI 自带的共享 daemon。 */
  function startManagedCodexDaemon(codexBin) {
    return new Promise((resolve, reject) => {
      const proc = spawn(codexBin, ['app-server', 'daemon', 'start'], {
        stdio: ['ignore', 'pipe', 'pipe'],
        env: codexSpawnEnv(),
        windowsHide: true,
        shell: platform === 'win32' && codexBin.toLowerCase().endsWith('.cmd'),
      })
      let stdout = ''
      let stderr = ''
      const timer = setTimeout(() => {
        try { proc.kill() } catch {}
        reject(new Error('codex app-server daemon start 超时'))
      }, 30_000)
      proc.stdout?.on('data', (chunk) => {
        stdout = `${stdout}${chunk.toString('utf8')}`.slice(-2048)
      })
      proc.stderr?.on('data', (chunk) => {
        stderr = `${stderr}${chunk.toString('utf8')}`.slice(-2048)
      })
      proc.once('error', (error) => {
        clearTimeout(timer)
        reject(error)
      })
      proc.once('exit', (code) => {
        clearTimeout(timer)
        if (code === 0) return resolve({ stdout, stderr })
        const detail = String(stderr || stdout || '').trim().slice(-600)
        reject(new Error(`codex app-server daemon start 退出 (${code})${detail ? `: ${detail}` : ''}`))
      })
    })
  }

  /**
   * 连接到宿主机 Codex：
   * - 优先复用已有共享控制 socket；
   * - 其次通过官方 `codex app-server proxy` 接入；
   * - 新版桌面端使用私有 stdio 且没有共享 socket 时，启动 CLI 自带的独立共享 daemon 后重试。
   *   只管理这个独立 daemon，绝不关闭或接管桌面端自己的 app-server。
   */
  async function connectCodexUpstream() {
    if (typeof codexConnectOverride === 'function') return codexConnectOverride()

    const existing = await connectExistingCodexSocket()
    if (existing) return existing

    const codexBin = findFirstExistingBinary(candidateCodexBinaries(homeDir, platform))
    if (!codexBin) throw new Error('远端宿主机未找到 Codex 可执行文件')

    let proxyError = null
    try {
      return await connectCodexViaProxy(codexBin)
    } catch (error) {
      proxyError = error
    }

    const message = String(proxyError?.message || '')
    const missingSharedSocket = /failed to connect|No such file|os error 2|app-server-control|control socket|cannot find the path/i.test(message)
    if (!missingSharedSocket) throw proxyError

    logger.warn?.('[agent-bridge] 未找到 Codex 共享控制通道，启动独立 app-server daemon')
    try {
      await startManagedCodexDaemon(codexBin)
    } catch (error) {
      throw new Error(`${message}；自动启动共享 Codex app-server 失败: ${String(error?.message || error)}`)
    }

    const afterStart = await connectExistingCodexSocket()
    if (afterStart) return afterStart
    return connectCodexViaProxy(codexBin)
  }

  // ───────────────────────────── E2E HTTP 处理器 ─────────────────────────────

  function sendEncryptedJson({ writeFrame, finish }, status, obj) {
    const body = Buffer.from(JSON.stringify(obj), 'utf8')
    writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({
      s: status,
      h: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
    })))
    writeFrame(FRAME_DATA, body)
    finish({ t: 'end' })
  }

  function parseJsonBody(bodyBuffer) {
    if (!bodyBuffer || bodyBuffer.length === 0) return {}
    try {
      const parsed = JSON.parse(bodyBuffer.toString('utf8'))
      return parsed && typeof parsed === 'object' ? parsed : {}
    } catch {
      return {}
    }
  }

  async function handleCapabilities(ctx, { scopeAgent = null } = {}) {
    const [agy, codex, hermesStatus] = await Promise.all([
      discoverAntigravity('antigravity', { allowLaunch: false }).catch(() => null),
      probeCodexStatus().catch(() => ({ available: false, transportMode: 'UNAVAILABLE', daemonReused: false })),
      hermes.probeHermesStatus().catch(() => ({
        available: false,
        running: false,
        transportMode: 'UNAVAILABLE',
        apiOrigin: '',
        codeVersion: '',
        authMode: 'basic',
        authConfigured: false,
        username: '',
      })),
    ])
    const agyBin = agy ? 'running' : findFirstExistingBinary(candidateAntigravityBinaries(homeDir, platform))
    const screens = typeof screenCapabilities === 'function'
      ? screenCapabilities()
      : { hostScreen: false, hostScreenEnabled: false, virtualScreen: false }
    const include = (name) => !scopeAgent || scopeAgent === name
    sendEncryptedJson(ctx, 200, {
      ok: true,
      protocolVersion: 1,
      platform,
      home: homeDir,
      ptyMode: platform === 'win32' ? 'pipe' : 'pty',
      ...(scopeAgent ? { primaryAgent: scopeAgent, scoped: true } : {}),
      antigravity: include('antigravity')
        ? {
          available: Boolean(agy || agyBin),
          running: Boolean(agy),
          transportMode: agy?.transportMode || (agyBin ? 'PERSISTENT_LS' : 'UNAVAILABLE'),
          lsVersion: agy?.lsVersion || '',
          appDataDir: 'antigravity',
        }
        : { available: false, running: false, transportMode: 'UNAVAILABLE', lsVersion: '', appDataDir: 'antigravity' },
      codex: include('codex')
        ? {
          available: Boolean(codex?.available),
          running: Boolean(codex?.running),
          desktopRunning: Boolean(codex?.desktopRunning),
          daemonRunning: Boolean(codex?.daemonRunning),
          installed: Boolean(codex?.installed ?? codex?.binary),
          transportMode: codex?.transportMode || 'UNAVAILABLE',
          daemonReused: Boolean(codex?.daemonReused),
        }
        : {
          available: false,
          running: false,
          desktopRunning: false,
          daemonRunning: false,
          installed: false,
          transportMode: 'UNAVAILABLE',
          daemonReused: false,
        },
      hermes: include('hermes')
        ? {
          available: Boolean(hermesStatus?.available),
          running: Boolean(hermesStatus?.running),
          transportMode: hermesStatus?.transportMode || 'UNAVAILABLE',
          apiOrigin: hermesStatus?.apiOrigin || '',
          codeVersion: hermesStatus?.codeVersion || '',
          authMode: 'basic',
          authConfigured: Boolean(hermesStatus?.authConfigured),
          username: hermesStatus?.username || '',
        }
        : {
          available: false,
          running: false,
          transportMode: 'UNAVAILABLE',
          apiOrigin: '',
          codeVersion: '',
          authMode: 'basic',
          authConfigured: false,
          username: '',
        },
      // 屏幕能力与 Codex / Antigravity / Hermes 连接解耦：任一已绑定的 E2EE 会话都可走
      // /botmode/api/host-screen/*（物理主屏）或 /gw/*（虚拟屏）访问同一台 acdRemote。
      screens: {
        hostScreen: Boolean(screens?.hostScreen),
        hostScreenEnabled: Boolean(screens?.hostScreenEnabled),
        virtualScreen: Boolean(screens?.virtualScreen),
      },
      dshAvailable: include('dsh') && Boolean(typeof dshAvailable === 'function' ? dshAvailable() : dshAvailable),
    })
  }

  async function handleAntigravityRpc(parsedUrl, method, bodyBuffer, ctx) {
    if (method !== 'POST') {
      return sendEncryptedJson(ctx, 405, { error: 'method_not_allowed' })
    }
    const rpcPath = parsedUrl.pathname.slice('/__agent/antigravity/rpc/'.length)
    if (!ALLOWED_ANTIGRAVITY_SERVICES.some((prefix) => rpcPath.startsWith(prefix))) {
      return sendEncryptedJson(ctx, 403, { error: 'forbidden_rpc_service', path: rpcPath })
    }
    const appDataDir = parsedUrl.searchParams.get('appDataDir') || 'antigravity'
    if (!isValidAppDataDir(appDataDir)) {
      return sendEncryptedJson(ctx, 400, { error: 'invalid_app_data_dir' })
    }

    const forwardOnce = async (forceRefresh) => {
      let target
      try {
        target = await discoverAntigravity(appDataDir, { forceRefresh, allowLaunch: true })
      } catch (err) {
        if (err?.code === 'LANGUAGE_SERVER_NOT_FOUND') {
          sendEncryptedJson(ctx, 503, { error: 'language_server_not_found', message: err.message })
          return true
        }
        sendEncryptedJson(ctx, 502, { error: 'antigravity_unavailable', message: String(err?.message || err) })
        return true
      }
      if (!target) {
        sendEncryptedJson(ctx, 503, { error: 'language_server_not_found', message: '远端宿主机未运行 Antigravity language_server' })
        return true
      }

      return new Promise((resolve) => {
        const upReq = http.request(
          {
            hostname: '127.0.0.1',
            port: target.httpPort,
            path: `/${rpcPath}`,
            method: 'POST',
            agent: localHttpAgent,
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'connect-protocol-version': '1',
              'x-codeium-csrf-token': target.csrfToken,
              'x-antigravity-csrf-token': target.csrfToken,
              'accept-encoding': 'identity',
              ...(bodyBuffer ? { 'content-length': String(bodyBuffer.length) } : {}),
            },
          },
          (upRes) => {
            const status = upRes.statusCode || 502
            if ((status === 401 || status === 403) && !forceRefresh) {
              upRes.resume()
              agyCache.delete(appDataDir)
              resolve(false)
              return
            }
            ctx.writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({
              s: status,
              h: { 'content-type': upRes.headers['content-type'] || 'application/json; charset=utf-8', 'cache-control': 'no-store' },
            })))
            let closed = false
            ctx.res?.on?.('close', () => {
              closed = true
              upRes.destroy()
            })
            upRes.on('data', (chunk) => {
              if (closed) return
              ctx.writeFrame(FRAME_DATA, chunk)
            })
            upRes.on('end', () => {
              ctx.finish({ t: 'end' })
              resolve(true)
            })
            upRes.on('error', (err) => {
              ctx.finish({ t: 'error', message: String(err?.message || err) })
              resolve(true)
            })
          },
        )
        upReq.on('error', (err) => {
          if (!forceRefresh) {
            agyCache.delete(appDataDir)
            resolve(false)
            return
          }
          sendEncryptedJson(ctx, 502, { error: 'antigravity_upstream_error', message: String(err?.message || err) })
          resolve(true)
        })
        if (bodyBuffer && bodyBuffer.length > 0) upReq.end(bodyBuffer)
        else upReq.end('{}')
      })
    }

    const done = await forwardOnce(false)
    if (!done) await forwardOnce(true)
  }

  async function handleFsEndpoint(pathname, bodyBuffer, ctx) {
    const body = parseJsonBody(bodyBuffer)
    try {
      if (pathname === '/__agent/fs/dirs') {
        const resolved = resolveSafeFsPath(body.path, homeDir, platform)
        if (resolved === '__drives__') {
          return sendEncryptedJson(ctx, 200, {
            path: '/',
            parent: null,
            home: homeDir,
            entries: listWindowsDrives().map((d) => ({ name: d.name, path: d.path, hidden: false })),
          })
        }
        const raw = readdirSync(resolved, { withFileTypes: true })
        const entries = raw
          .filter((d) => d.isDirectory())
          .map((d) => ({ name: d.name, path: path.join(resolved, d.name), hidden: d.name.startsWith('.') }))
          .sort((a, b) => Number(a.hidden) - Number(b.hidden) || a.name.toLowerCase().localeCompare(b.name.toLowerCase()))
        const parent = path.dirname(resolved)
        const hasParent = parent && parent !== resolved
        return sendEncryptedJson(ctx, 200, {
          path: resolved,
          parent: hasParent ? parent : (platform === 'win32' ? '__drives__' : null),
          home: homeDir,
          entries,
        })
      }

      if (pathname === '/__agent/fs/mkdir') {
        const parentResolved = resolveSafeFsPath(body.parentPath, homeDir, platform)
        const name = String(body.name || '').trim()
        if (!name || name === '.' || name === '..' || /[\\/\0]/.test(name)) {
          return sendEncryptedJson(ctx, 400, { error: 'invalid_dir_name', message: '文件夹名称不合法' })
        }
        const target = path.join(parentResolved, name)
        mkdirSync(target, { recursive: true })
        return sendEncryptedJson(ctx, 200, { ok: true, path: target })
      }

      if (pathname === '/__agent/fs/list') {
        const resolved = resolveSafeFsPath(body.path, homeDir, platform)
        if (resolved === '__drives__') {
          return sendEncryptedJson(ctx, 200, {
            path: '/',
            home: homeDir,
            entries: listWindowsDrives(),
          })
        }
        const entries = readdirSync(resolved, { withFileTypes: true }).map((d) => {
          const full = path.join(resolved, d.name)
          const isDir = d.isDirectory()
          let sizeBytes = 0
          if (!isDir) {
            try { sizeBytes = statSync(full).size } catch {}
          }
          return {
            name: d.name,
            path: full,
            isDir,
            sizeBytes,
            hidden: d.name.startsWith('.'),
          }
        }).sort((a, b) =>
          Number(b.isDir) - Number(a.isDir)
          || Number(a.hidden) - Number(b.hidden)
          || a.name.toLowerCase().localeCompare(b.name.toLowerCase()),
        )
        return sendEncryptedJson(ctx, 200, { path: resolved, home: homeDir, entries })
      }

      if (pathname === '/__agent/fs/read') {
        const resolved = resolveSafeFsPath(body.path, homeDir, platform)
        const st = statSync(resolved)
        if (!st.isFile()) return sendEncryptedJson(ctx, 400, { error: 'not_a_file', message: '目标不是普通文件' })
        if (st.size > MAX_READ_FILE_BYTES) {
          return sendEncryptedJson(ctx, 413, { error: 'file_too_large', message: '文件超过 32MB 上限' })
        }
        ctx.writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({
          s: 200,
          h: {
            'content-type': 'application/octet-stream',
            'content-length': String(st.size),
            'cache-control': 'no-store',
          },
        })))
        await new Promise((resolve) => {
          const rs = createReadStream(resolved, { highWaterMark: 64 * 1024 })
          let closed = false
          ctx.res?.on?.('close', () => {
            closed = true
            rs.destroy()
            resolve()
          })
          rs.on('data', (chunk) => {
            if (!closed) ctx.writeFrame(FRAME_DATA, chunk)
          })
          rs.on('end', () => {
            ctx.finish({ t: 'end' })
            resolve()
          })
          rs.on('error', (err) => {
            ctx.finish({ t: 'error', message: String(err?.message || err) })
            resolve()
          })
        })
        return
      }

      if (pathname === '/__agent/fs/upload') {
        const subdir = String(body.subdir || '.quay-agent/attachments').replace(/^[/\\]+/, '')
        if (subdir.includes('..') || subdir.includes('\0')) {
          return sendEncryptedJson(ctx, 400, { error: 'invalid_subdir' })
        }
        const safeFile = String(body.fileName || 'attachment.bin')
          .replace(/[^A-Za-z0-9._\u4e00-\u9fa5-]/g, '_')
          .slice(0, 96) || 'attachment.bin'
        const rawBytes = Buffer.from(String(body.dataBase64 || ''), 'base64')
        if (rawBytes.length > MAX_UPLOAD_BYTES) {
          return sendEncryptedJson(ctx, 413, { error: 'upload_too_large' })
        }
        const dir = path.resolve(homeDir, subdir)
        mkdirSync(dir, { recursive: true })
        const outPath = path.join(dir, `${Date.now()}-${randomBytes(3).toString('hex')}-${safeFile}`)
        writeFileSync(outPath, rawBytes)
        return sendEncryptedJson(ctx, 200, { ok: true, path: outPath, sizeBytes: rawBytes.length })
      }

      return sendEncryptedJson(ctx, 404, { error: 'not_found' })
    } catch (err) {
      return sendEncryptedJson(ctx, 500, { error: 'fs_error', message: String(err?.message || err) })
    }
  }

  async function handleHttp(envelope, ctx, { scopeAgent = null } = {}) {
    const parsedUrl = new URL(envelope.p, 'http://agent.invalid')
    const method = String(envelope.m || 'GET').toUpperCase()
    const bodyBuffer = typeof envelope.b === 'string' && envelope.b.length > 0
      ? Buffer.from(envelope.b, 'base64url')
      : null

    if (parsedUrl.pathname === '/__agent/capabilities') {
      return handleCapabilities(ctx, { scopeAgent })
    }
    if (hermes.isHermesPath(parsedUrl.pathname)) {
      if (scopeAgent && scopeAgent !== 'hermes') {
        return sendEncryptedJson(ctx, 403, { error: 'agent_scope_mismatch', agentType: scopeAgent })
      }
      return hermes.handleHttp(envelope, ctx)
    }
    if (parsedUrl.pathname === '/__agent/system') {
      if (method !== 'GET') {
        return sendEncryptedJson(ctx, 405, { error: 'method_not_allowed' })
      }
      const diskPath = parsedUrl.searchParams.get('disk_path') || parsedUrl.searchParams.get('diskPath') || ''
      const info = await getHostSystemInfo({ diskPath })
      return sendEncryptedJson(ctx, 200, info)
    }
    if (parsedUrl.pathname.startsWith('/__agent/antigravity/rpc/')) {
      if (scopeAgent && scopeAgent !== 'antigravity') {
        return sendEncryptedJson(ctx, 403, { error: 'agent_scope_mismatch', agentType: scopeAgent })
      }
      return handleAntigravityRpc(parsedUrl, method, bodyBuffer, ctx)
    }
    if (parsedUrl.pathname.startsWith('/__agent/fs/')) {
      return handleFsEndpoint(parsedUrl.pathname, bodyBuffer, ctx)
    }
    return sendEncryptedJson(ctx, 404, { error: 'unknown_agent_endpoint', path: parsedUrl.pathname })
  }

  // ───────────────────────────── E2E WebSocket 桥处理器 ─────────────────────────────

  function handleAntigravityStreamWs(parsedUrl, bridge) {
    const cascadeId = String(parsedUrl.searchParams.get('cascadeId') || '').trim()
    const appDataDir = parsedUrl.searchParams.get('appDataDir') || 'antigravity'
    if (!cascadeId || !isValidAppDataDir(appDataDir)) {
      bridge.sendControl({ t: 'error', message: 'invalid cascadeId or appDataDir' })
      bridge.shutdown(1008, 'bad params')
      return { onClientMessage() {}, close() {} }
    }

    let upReq = null
    let closed = false
    const cleanup = () => {
      if (closed) return
      closed = true
      try { upReq?.destroy() } catch {}
    }

    const startStream = async (useLegacy, forceRefresh = false) => {
      let target
      try {
        target = await discoverAntigravity(appDataDir, { forceRefresh, allowLaunch: true })
      } catch (err) {
        bridge.sendControl({ t: 'error', message: String(err?.message || err) })
        bridge.shutdown(1011, 'antigravity unavailable')
        return
      }
      if (closed) return
      const servicePath = useLegacy
        ? '/exa.language_server_pb.LanguageServerService/StreamCascadeReactiveUpdates'
        : '/exa.language_server_pb.LanguageServerService/StreamAgentStateUpdates'
      const reqPayload = useLegacy
        ? JSON.stringify({ protocolVersion: 1, id: cascadeId, subscriberId: `quay-gw-${randomBytes(4).toString('hex')}` })
        : JSON.stringify({
          conversationId: cascadeId,
          subscriberId: `quay-gw-${randomBytes(4).toString('hex')}`,
          trajectoryVerbosity: 'CLIENT_TRAJECTORY_VERBOSITY_PROD_UI',
        })
      const framed = encodeConnectEnvelope(reqPayload)
      const parser = new ConnectStreamParser()

      upReq = http.request(
        {
          hostname: '127.0.0.1',
          port: target.httpPort,
          path: servicePath,
          method: 'POST',
          headers: {
            'content-type': 'application/connect+json',
            'connect-protocol-version': '1',
            'accept-encoding': 'identity',
            'connect-accept-encoding': 'identity',
            'x-codeium-csrf-token': target.csrfToken,
            'x-antigravity-csrf-token': target.csrfToken,
            'content-length': String(framed.length),
          },
        },
        (upRes) => {
          if (closed) {
            upRes.destroy()
            return
          }
          if ((upRes.statusCode === 401 || upRes.statusCode === 403) && !forceRefresh) {
            upRes.resume()
            agyCache.delete(appDataDir)
            void startStream(useLegacy, true)
            return
          }
          if ((upRes.statusCode === 404 || upRes.statusCode === 501) && !useLegacy) {
            upRes.resume()
            void startStream(true, forceRefresh)
            return
          }
          if (upRes.statusCode < 200 || upRes.statusCode >= 300) {
            upRes.resume()
            bridge.sendControl({ t: 'error', message: `antigravity stream HTTP ${upRes.statusCode}` })
            bridge.shutdown(1011, 'stream failed')
            return
          }
          upRes.on('data', (chunk) => {
            if (closed) return
            try {
              for (const frame of parser.push(chunk)) {
                if (frame.isEndStream) {
                  bridge.sendData(0x01, Buffer.from(JSON.stringify({ kind: 'end', error: frame.json?.error || null })))
                  bridge.shutdown(1000, 'end_stream')
                  return
                }
                const kind = useLegacy ? 'reactive_tick' : 'agent_state'
                bridge.sendData(0x01, Buffer.from(JSON.stringify({ kind, frame: frame.json })))
              }
            } catch (err) {
              bridge.sendControl({ t: 'error', message: String(err?.message || err) })
              bridge.shutdown(1011, 'parse error')
            }
          })
          upRes.on('end', () => {
            if (!closed) {
              bridge.sendData(0x01, Buffer.from(JSON.stringify({ kind: 'end', error: null })))
              bridge.shutdown(1000, 'eof')
            }
          })
          upRes.on('error', (err) => {
            if (!closed) {
              bridge.sendControl({ t: 'error', message: String(err?.message || err) })
              bridge.shutdown(1011, 'stream error')
            }
          })
        },
      )
      upReq.on('error', (err) => {
        if (!closed) {
          agyCache.delete(appDataDir)
          bridge.sendControl({ t: 'error', message: String(err?.message || err) })
          bridge.shutdown(1011, 'upstream error')
        }
      })
      upReq.end(framed)
    }

    void startStream(false)
    return { onClientMessage() {}, close: cleanup }
  }

  function handleCodexRpcWs(bridge) {
    let closed = false
    let upstream = null
    const pendingClientMsgs = []
    const parser = new FrameParser({ maxPayload: 64 * 1024 * 1024, expectMasked: false })

    const writeUpstreamWs = (opcode, payload) => {
      if (closed || !upstream) return
      const encoded = encodeFrame({ opcode, payload, mask: true })
      if (upstream.kind === 'ws_socket') {
        upstream.socket.write(encoded)
      } else if (upstream.kind === 'stdio_ws') {
        upstream.proc.stdin.write(encoded)
      }
    }

    const onUpstreamRaw = (chunk) => {
      if (closed) return
      let messages
      try {
        messages = parser.push(chunk)
      } catch (err) {
        bridge.sendControl({ t: 'error', message: `codex ws parse: ${String(err?.message || err)}` })
        bridge.shutdown(1002, 'codex parse error')
        return
      }
      for (const msg of messages) {
        if (msg.opcode === OPCODE.PING) {
          writeUpstreamWs(OPCODE.PONG, msg.payload)
          continue
        }
        if (msg.opcode === OPCODE.PONG) continue
        if (msg.opcode === OPCODE.CLOSE) {
          bridge.sendControl({ t: 'close', code: 1000, reason: 'codex closed' })
          bridge.shutdown(1000, 'codex closed')
          return
        }
        bridge.sendData(msg.opcode === OPCODE.TEXT ? 0x01 : 0x02, msg.payload)
      }
    }

    const cleanup = () => {
      if (closed) return
      closed = true
      if (upstream?.kind === 'ws_socket') {
        try { upstream.socket.destroy() } catch {}
      } else if (upstream?.kind === 'stdio_ws') {
        try { upstream.proc.kill() } catch {}
      }
      upstream = null
    }

    connectCodexUpstream()
      .then((conn) => {
        if (closed) {
          if (conn.kind === 'ws_socket') try { conn.socket.destroy() } catch {}
          if (conn.kind === 'stdio_ws') try { conn.proc.kill() } catch {}
          return
        }
        upstream = conn
        if (conn.kind === 'ws_socket') {
          conn.socket.on('data', onUpstreamRaw)
          conn.socket.on('close', () => {
            if (!closed) {
              bridge.sendControl({ t: 'close', code: 1000, reason: 'codex disconnected' })
              bridge.shutdown(1000, 'codex disconnected')
            }
          })
          conn.socket.on('error', (err) => {
            if (!closed) {
              bridge.sendControl({ t: 'error', message: String(err?.message || err) })
              bridge.shutdown(1011, 'codex error')
            }
          })
        } else {
          conn.proc.stdout.on('data', onUpstreamRaw)
          conn.proc.on('exit', () => {
            if (!closed) {
              bridge.sendControl({ t: 'close', code: 1000, reason: 'codex proxy exited' })
              bridge.shutdown(1000, 'codex proxy exited')
            }
          })
        }
        if (conn.leftover && conn.leftover.length > 0) onUpstreamRaw(conn.leftover)
        for (const item of pendingClientMsgs.splice(0)) {
          writeUpstreamWs(item.opcode === 0x01 ? OPCODE.TEXT : OPCODE.BINARY, item.payload)
        }
      })
      .catch((err) => {
        if (!closed) {
          logger.warn?.('[agent-bridge] codex connect failed:', String(err?.message || err))
          bridge.sendControl({ t: 'error', message: String(err?.message || err) })
          bridge.shutdown(1011, 'codex connect failed')
        }
      })

    return {
      onClientMessage(opcode, payload) {
        if (closed) return
        if (!upstream) {
          pendingClientMsgs.push({ opcode, payload })
          return
        }
        writeUpstreamWs(opcode === 0x01 ? OPCODE.TEXT : OPCODE.BINARY, payload)
      },
      close: cleanup,
    }
  }

  function handlePtyWs(parsedUrl, bridge) {
    const cols = Math.max(20, Math.min(300, Number(parsedUrl.searchParams.get('cols')) || 96))
    const rows = Math.max(8, Math.min(120, Number(parsedUrl.searchParams.get('rows')) || 28))
    let cwd = homeDir
    try {
      const candidate = resolveSafeFsPath(parsedUrl.searchParams.get('cwd') || '', homeDir, platform)
      if (candidate && candidate !== '__drives__' && existsSync(candidate) && statSync(candidate).isDirectory()) {
        cwd = candidate
      }
    } catch {}

    let proc = null
    let closed = false

    const cleanup = () => {
      if (closed) return
      closed = true
      if (!proc) return
      const pid = proc.pid
      if (platform === 'win32' && pid) {
        try {
          spawn('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true })
        } catch {}
      } else {
        try { proc.kill('SIGTERM') } catch {}
      }
      proc = null
    }

    try {
      if (platform === 'win32') {
        const ps = findFirstExistingBinary(['pwsh.exe', 'powershell.exe', 'cmd.exe']) || 'powershell.exe'
        const isCmd = ps.toLowerCase().endsWith('cmd.exe')
        const args = isCmd
          ? ['/Q', '/K', 'chcp 65001 >nul']
          : ['-NoLogo', '-NoExit', '-Command', '[Console]::InputEncoding=[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new()']
        proc = spawn(ps, args, { cwd, stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
      } else {
        const py = findFirstExistingBinary(['python3', 'python'])
        const shell = process.env.SHELL || '/bin/bash'
        if (py) {
          const pyScript = [
            'import os, pty, select, sys, struct, fcntl, termios',
            `pid, fd = pty.fork()`,
            `if pid == 0: os.execvpe(${JSON.stringify(shell)}, [${JSON.stringify(shell)}, '-l'], os.environ)`,
            `fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', ${rows}, ${cols}, 0, 0))`,
            'while True:',
            '  r, _, _ = select.select([fd, sys.stdin], [], [])',
            '  if fd in r:',
            '    try: d = os.read(fd, 4096)',
            '    except OSError: break',
            '    if not d: break',
            '    os.write(1, d)',
            '  if sys.stdin in r:',
            '    d = os.read(0, 4096)',
            '    if not d: break',
            '    os.write(fd, d)',
          ].join('\n')
          proc = spawn(py, ['-u', '-c', pyScript], {
            cwd,
            env: { ...process.env, TERM: 'xterm-256color', COLUMNS: String(cols), LINES: String(rows) },
            stdio: ['pipe', 'pipe', 'pipe'],
          })
        } else {
          proc = spawn(shell, ['-i'], {
            cwd,
            env: { ...process.env, TERM: 'xterm-256color' },
            stdio: ['pipe', 'pipe', 'pipe'],
          })
        }
      }
    } catch (err) {
      bridge.sendControl({ t: 'error', message: `pty spawn failed: ${String(err?.message || err)}` })
      bridge.shutdown(1011, 'pty spawn failed')
      return { onClientMessage() {}, close: cleanup }
    }

    proc.stdout?.on('data', (chunk) => {
      if (!closed) bridge.sendData(0x01, chunk)
    })
    proc.stderr?.on('data', (chunk) => {
      if (!closed) bridge.sendData(0x01, chunk)
    })
    proc.on('exit', (code) => {
      if (!closed) {
        bridge.sendControl({ t: 'close', code: 1000, reason: `pty exited (${code ?? 0})` })
        bridge.shutdown(1000, 'pty exited')
      }
    })
    proc.on('error', (err) => {
      if (!closed) {
        bridge.sendControl({ t: 'error', message: String(err?.message || err) })
        bridge.shutdown(1011, 'pty error')
      }
    })

    return {
      onClientMessage(_opcode, payload) {
        if (closed || !proc?.stdin?.writable) return
        const str = payload.toString('utf8')
        if (str.startsWith('{"type":"resize"')) return // 轻量控制帧不写入 shell stdin
        proc.stdin.write(payload)
      },
      close: cleanup,
    }
  }

  function handleWs(targetPath, bridge, init = {}) {
    const scopeAgent = init?.scopeAgent || null
    const parsedUrl = new URL(targetPath, 'http://agent.invalid')
    if (hermes.isHermesPath(parsedUrl.pathname)) {
      if (scopeAgent && scopeAgent !== 'hermes') {
        bridge.sendControl({ t: 'error', message: `agent_scope_mismatch: ${scopeAgent}` })
        bridge.shutdown(1008, 'agent scope mismatch')
        return { onClientMessage() {}, close() {} }
      }
      return hermes.handleWs(targetPath, bridge, init)
    }
    if (parsedUrl.pathname === '/__agent/antigravity/stream') {
      if (scopeAgent && scopeAgent !== 'antigravity') {
        bridge.sendControl({ t: 'error', message: `agent_scope_mismatch: ${scopeAgent}` })
        bridge.shutdown(1008, 'agent scope mismatch')
        return { onClientMessage() {}, close() {} }
      }
      return handleAntigravityStreamWs(parsedUrl, bridge)
    }
    if (parsedUrl.pathname === '/__agent/codex/rpc') {
      if (scopeAgent && scopeAgent !== 'codex') {
        bridge.sendControl({ t: 'error', message: `agent_scope_mismatch: ${scopeAgent}` })
        bridge.shutdown(1008, 'agent scope mismatch')
        return { onClientMessage() {}, close() {} }
      }
      return handleCodexRpcWs(bridge)
    }
    if (parsedUrl.pathname === '/__agent/pty') {
      return handlePtyWs(parsedUrl, bridge)
    }
    bridge.sendControl({ t: 'error', message: `unknown agent ws endpoint: ${parsedUrl.pathname}` })
    bridge.shutdown(1008, 'unknown endpoint')
    return { onClientMessage() {}, close() {} }
  }

  function isAgentPath(rawPath) {
    return typeof rawPath === 'string' && (rawPath === AGENT_PREFIX || rawPath.startsWith(`${AGENT_PREFIX}/`))
  }

  function close() {
    try { localHttpAgent.destroy() } catch {}
    try { hermes.close() } catch {}
  }

  return {
    isAgentPath,
    handleHttp,
    handleWs,
    discoverAntigravity,
    probeCodexStatus,
    connectCodexUpstream,
    discoverHermes: hermes.discoverHermes,
    probeHermesStatus: hermes.probeHermesStatus,
    setHermesBasicAuth: hermes.setBasicAuthCredentials,
    close,
  }
}
