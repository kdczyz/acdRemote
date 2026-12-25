import { execFile, spawn } from 'node:child_process'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import { homedir, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { acceptUpgrade, connectWebSocket } from '../../remote/src/ws.mjs'
import {
  buildMirrorChannels,
  downloadArtifactWithMirrors,
  rankMirrorChannels,
} from '../../virtual-screen/host/vm-mirrors.js'
import {
  FallbackHostScreenDaemon,
  buildUnavailableGuidance,
  ensureWindowsFfmpeg,
  findFfmpegBinary,
} from './fallback-daemon.js'
import {
  MSG_TYPE,
  buildCtrlJsonPacket,
  isLoopbackRemoteAddress,
  parseDshvPacket,
} from './protocol.js'

const execFileAsync = promisify(execFile)
const HERE = dirname(fileURLToPath(import.meta.url))
const MODULE_ROOT = dirname(HERE)
const DEFAULT_HOSTSCREEN_RELEASE_TAG = 'hostscreen-v1'

function detectX11Display() {
  if (process.platform !== 'linux') return ''
  const explicit = String(process.env.BOTSCREEN_HOST_DISPLAY || process.env.DISPLAY || '').trim()
  if (explicit) return explicit
  try {
    const entries = readdirSync('/tmp/.X11-unix').filter((n) => /^X\d+$/.test(n))
    if (entries.includes('X0')) return ':0'
    if (entries.includes('X10')) return ':10'
    if (entries.length > 0) return `:${entries[0].slice(1)}`
  } catch {}
  return ':0'
}

export function defaultHostScreenCacheRoot(storeRoot = '') {
  const envDir = String(process.env.BOTSCREEN_HOST_SCREEN_CACHE_DIR || '').trim()
  if (envDir) return envDir
  const base = storeRoot || join(homedir(), '.dsh', 'botmode')
  return join(base, 'host-screen')
}

export function computeNativeSourceFingerprint(platform = process.platform) {
  const hash = createHash('sha256')
  hash.update(`platform:${platform}:arch:${process.arch}\n`)
  const files = []
  if (platform === 'darwin') {
    files.push(join(MODULE_ROOT, 'native', 'src', 'macos', 'Sources', 'dsh-hostscreen', 'main.swift'))
  } else {
    files.push(join(MODULE_ROOT, 'native', 'CMakeLists.txt'))
    const dirs = [
      join(MODULE_ROOT, 'native', 'src', 'common'),
      join(MODULE_ROOT, 'native', 'src', platform === 'win32' ? 'windows' : 'linux'),
    ]
    for (const d of dirs) {
      if (!existsSync(d)) continue
      try {
        for (const name of readdirSync(d).sort()) {
          files.push(join(d, name))
        }
      } catch {}
    }
  }
  let count = 0
  for (const f of files) {
    if (!existsSync(f)) continue
    try {
      hash.update(f)
      hash.update(readFileSync(f))
      count += 1
    } catch {}
  }
  return count > 0 ? hash.digest('hex').slice(0, 16) : ''
}

function cachedBinaryPath(cacheRoot = '', platform = process.platform) {
  const ext = platform === 'win32' ? '.exe' : ''
  const root = cacheRoot || defaultHostScreenCacheRoot()
  return join(root, 'bin', `dsh-hostscreen${ext}`)
}

function isCachedBinaryFresh(binPath, platform = process.platform) {
  if (!binPath || !existsSync(binPath)) return false
  const metaPath = `${binPath}.meta.json`
  const curFp = computeNativeSourceFingerprint(platform)
  if (!curFp) return true
  if (!existsSync(metaPath)) return true
  try {
    const meta = JSON.parse(readFileSync(metaPath, 'utf8'))
    if (meta?.sourceFingerprint && meta.sourceFingerprint !== curFp) return false
    return true
  } catch {
    return true
  }
}

export function hostScreenArtifactName(platform = process.platform, arch = process.arch) {
  if (platform === 'darwin') return 'dsh-hostscreen-darwin-universal.tar.gz'
  if (platform === 'win32') return `dsh-hostscreen-win32-${arch === 'arm64' ? 'arm64' : 'x64'}.tar.gz`
  return `dsh-hostscreen-linux-${arch === 'arm64' ? 'aarch64' : 'x64'}.tar.gz`
}

async function allocatePort(preferredPort) {
  const tryListen = (port) => new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.unref()
    srv.once('error', reject)
    srv.listen(port, '127.0.0.1', () => {
      const addr = srv.address()
      const actual = typeof addr === 'object' && addr ? addr.port : port
      srv.close(() => resolve(actual))
    })
  })
  try {
    return await tryListen(preferredPort)
  } catch {
    return tryListen(0)
  }
}

export function resolveHostScreenBinary(overrideBin = '', { cacheRoot = '', platform = process.platform, arch = process.arch } = {}) {
  const envBin = String(overrideBin || process.env.BOTSCREEN_HOST_SCREEN_BIN || '').trim()
  if (envBin && existsSync(envBin)) return envBin

  const plat = platform === 'win32'
    ? 'win32'
    : (platform === 'darwin' ? 'darwin' : 'linux')
  const ext = platform === 'win32' ? '.exe' : ''

  // Prefer persistent user-cache binary (immune to plugin reinstalls; macOS keeps TCC trust)
  const cached = cachedBinaryPath(cacheRoot, platform)
  if (isCachedBinaryFresh(cached, platform)) return cached
  const stdCached = cachedBinaryPath(defaultHostScreenCacheRoot(), platform)
  if (stdCached !== cached && isCachedBinaryFresh(stdCached, platform)) return stdCached

  const candidates = [
    ...(plat === 'darwin' ? [join(MODULE_ROOT, 'bin', 'darwin-universal', 'dsh-hostscreen')] : []),
    join(MODULE_ROOT, 'bin', `${plat}-${arch}`, `dsh-hostscreen${ext}`),
    join(MODULE_ROOT, 'bin', `${plat}-${arch === 'arm64' ? 'aarch64' : arch}`, `dsh-hostscreen${ext}`),
    ...(plat === 'linux' && arch === 'x64' ? [join(MODULE_ROOT, 'bin', 'linux-x86_64', 'dsh-hostscreen')] : []),
    join(MODULE_ROOT, 'native', 'build', `dsh-hostscreen${ext}`),
    join(MODULE_ROOT, 'native', 'build', 'Release', `dsh-hostscreen${ext}`),
    join(MODULE_ROOT, 'native', 'src', 'macos', '.build', 'release', 'dsh-hostscreen'),
  ]
  for (const p of candidates) {
    if (existsSync(p)) return p
  }
  return ''
}

export class HostScreenBridge {
  constructor({
    store = null,
    logger = null,
    getSettings = null,
    saveSettings = null,
    idleSleepMs = 10_000,
    takeoverIdleReleaseMs = 120_000,
    port = 0,
    source = '',
    cacheRoot = '',
    disableAutoProvision = false,
    forceFallback = false,
    fetchImpl = fetch,
  } = {}) {
    this.store = store
    this.logger = logger
    this.getSettings = getSettings
    this.saveSettings = saveSettings
    this.idleSleepMs = idleSleepMs
    this.takeoverIdleReleaseMs = takeoverIdleReleaseMs
    this.preferredPort = port || Number(process.env.BOTSCREEN_HOST_SCREEN_PORT || 6210)
    this.source = source || String(process.env.BOTSCREEN_HOST_SCREEN_SOURCE || '').trim()
    this.cacheRoot = cacheRoot || defaultHostScreenCacheRoot(store?.root || '')
    this.disableAutoProvision = Boolean(disableAutoProvision)
    this.forceFallback = Boolean(forceFallback || process.env.BOTSCREEN_HOST_SCREEN_FALLBACK === '1')
    this.fetchImpl = fetchImpl

    this._token = randomBytes(24).toString('hex')
    this._proc = null
    this._fallbackDaemon = null
    this._startingPromise = null
    this._provisionPromise = null
    this._provisionAttemptedAt = 0
    this._ffmpegDownloadAttemptedAt = 0
    this._provisioning = { phase: 'idle', message: '', error: '' }
    this._idleTimer = null
    this._clients = new Map() // clientId -> { id, label, ws, upstream, seq }
    this._holder = null // { clientId, label, since, lastInputAt }
    this._takeoverTimer = null
    this._lastState = {
      activeCodec: '',
      hw: false,
      width: 0,
      height: 0,
      fps: 30,
      backend: '',
    }
    this._seq = 1
    this._abrTimer = null
    this._liveBitrateKbps = 0
  }

  isEnabled() {
    if (process.env.BOTSCREEN_HOST_SCREEN === '1') return true
    if (process.env.BOTSCREEN_HOST_SCREEN === '0') return false
    const settings = typeof this.getSettings === 'function' ? this.getSettings() : null
    return Boolean(settings?.hostScreen?.enabled === true)
  }

  getConfig() {
    const settings = typeof this.getSettings === 'function' ? this.getSettings() : null
    const hs = settings?.hostScreen || {}
    const binPath = this.forceFallback ? '' : resolveHostScreenBinary('', { cacheRoot: this.cacheRoot })
    const ffmpegPath = binPath ? '' : findFfmpegBinary('', this.cacheRoot)
    return {
      enabled: this.isEnabled(),
      fps: Number(hs.fps) || 30,
      bitrateKbps: (Number(hs.bitrateKbps) > 0 && Number(hs.bitrateKbps) !== 4500) ? Number(hs.bitrateKbps) : 10_000,
      display: process.platform === 'linux' ? String(hs.display || detectX11Display()) : '',
      binaryAvailable: Boolean(binPath),
      binaryPath: binPath,
      fallbackAvailable: Boolean(ffmpegPath),
      platform: process.platform,
    }
  }

  async setConfig(patch = {}) {
    if (typeof this.saveSettings === 'function') {
      const cur = (typeof this.getSettings === 'function' ? this.getSettings() : {}) || {}
      const prevHs = cur.hostScreen || {}
      const nextHs = {
        ...prevHs,
        ...(patch.enabled !== undefined ? { enabled: Boolean(patch.enabled) } : {}),
        ...(patch.fps !== undefined ? { fps: Math.max(5, Math.min(60, Number(patch.fps) || 30)) } : {}),
        ...(patch.bitrateKbps !== undefined ? { bitrateKbps: Math.max(500, Math.min(20000, Number(patch.bitrateKbps) || 10_000)) } : {}),
        ...(patch.display !== undefined ? { display: String(patch.display || ':0') } : {}),
      }
      await this.saveSettings({ hostScreen: nextHs })
      if (!nextHs.enabled) {
        await this.shutdown()
      } else {
        // Pre-warm native daemon in background immediately so WS open gets frame 1 with zero spawn delay
        void this.ensureDaemon().catch(() => {})
      }
    }
    return this.getState()
  }

  async setLocalConfig(patch = {}, _req = null) {
    return this.setConfig(patch)
  }

  getState() {
    const cfg = this.getConfig()
    const hasRunning = Boolean((this._proc && !this._proc.killed) || this._fallbackDaemon)
    const available = Boolean(cfg.binaryAvailable || cfg.fallbackAvailable || this._fallbackDaemon)
    return {
      ok: true,
      enabled: cfg.enabled,
      available,
      running: hasRunning,
      platform: process.platform,
      viewers: this._clients.size,
      holder: this._holder ? { ...this._holder } : null,
      stream: { ...this._lastState },
      provisioning: { ...this._provisioning },
      unavailableReason: available ? '' : (this._provisioning.error || buildUnavailableGuidance(process.platform)),
      config: cfg,
    }
  }

  /**
   * Background warm-up called at plugin startup (when hostScreen is enabled) so
   * first-time native compilation / download finishes before any remote viewer connects.
   */
  async warmUp() {
    if (!this.isEnabled() || this.forceFallback) return ''
    return this.ensureBinary()
  }

  async ensureBinary() {
    if (this.forceFallback) return ''
    const existing = resolveHostScreenBinary('', { cacheRoot: this.cacheRoot })
    if (existing) return existing
    if (this.disableAutoProvision) return ''
    if (this._provisionPromise) return this._provisionPromise
    // Cooldown failed provision attempts for 60s so rapid reconnects fall through to fallback immediately
    if (this._provisionAttemptedAt && Date.now() - this._provisionAttemptedAt < 60_000) {
      return ''
    }

    this._provisionPromise = this.#provisionBinary().finally(() => {
      this._provisionAttemptedAt = Date.now()
      this._provisionPromise = null
    })
    return this._provisionPromise
  }

  async #provisionBinary() {
    const targetBin = cachedBinaryPath(this.cacheRoot, process.platform)
    mkdirSync(dirname(targetBin), { recursive: true })

    // Tier 1: Fast local native compile from bundled source (zero internet required)
    const compiled = await this.#tryLocalNativeCompile(targetBin).catch((err) => {
      const msg = err instanceof Error ? err.message : String(err)
      this.logger?.warn?.(`[host-screen] local native compile failed: ${msg}`)
      this._provisioning = { phase: 'fallback', message: '', error: msg }
      return ''
    })
    if (compiled && existsSync(compiled)) {
      this._provisioning = { phase: 'ready', message: '原生主屏幕采集组件已就绪', error: '' }
      return compiled
    }

    // Tier 2: Prebuilt binary download from GitHub Releases (`hostscreen-v1`) via CN+Global mirrors
    const downloaded = await this.#tryDownloadPrebuiltBinary(targetBin).catch((err) => {
      const msg = err instanceof Error ? err.message : String(err)
      this.logger?.info?.(`[host-screen] prebuilt binary download unavailable: ${msg}`)
      return ''
    })
    if (downloaded && existsSync(downloaded)) {
      this._provisioning = { phase: 'ready', message: '预编译主屏幕采集组件已就绪', error: '' }
      return downloaded
    }

    return ''
  }

  #writeBinaryMeta(targetBin, method) {
    try {
      writeFileSync(
        `${targetBin}.meta.json`,
        JSON.stringify({
          method,
          platform: process.platform,
          arch: process.arch,
          sourceFingerprint: computeNativeSourceFingerprint(process.platform),
          builtAt: new Date().toISOString(),
        }, null, 2),
        'utf8',
      )
    } catch {}
  }

  async #tryLocalNativeCompile(targetBin) {
    if (process.platform === 'darwin') {
      const swiftSrc = join(MODULE_ROOT, 'native', 'src', 'macos', 'Sources', 'dsh-hostscreen', 'main.swift')
      if (!existsSync(swiftSrc)) return ''
      const swiftcCandidates = ['/usr/bin/swiftc', 'swiftc']
      const available = []
      for (const cand of swiftcCandidates) {
        try {
          await execFileAsync(cand, ['--version'], { timeout: 3000 })
          if (!available.includes(cand)) available.push(cand)
        } catch {}
      }
      if (available.length === 0) return ''

      this._provisioning = { phase: 'compiling', message: '首次运行：正在编译 macOS 原生主屏幕引擎 (ScreenCaptureKit)…', error: '' }
      let lastError = null
      for (const swiftc of available) {
        this.logger?.info?.(`[host-screen] compiling macOS native daemon via ${swiftc}`)
        const tmpBin = `${targetBin}.tmp-${process.pid}-${Date.now()}`
        try {
          await execFileAsync(swiftc, [
            '-O',
            swiftSrc,
            '-framework', 'ScreenCaptureKit',
            '-framework', 'VideoToolbox',
            '-framework', 'CoreMedia',
            '-framework', 'CoreVideo',
            '-framework', 'AppKit',
            '-framework', 'Network',
            '-framework', 'Foundation',
            '-framework', 'ApplicationServices',
            '-o', tmpBin,
          ], { timeout: 120_000 })
          chmodSync(tmpBin, 0o755)
          try {
            await execFileAsync('/usr/bin/codesign', ['--force', '--sign', '-', tmpBin], { timeout: 15_000 })
          } catch {}
          renameSync(tmpBin, targetBin)
          this.#writeBinaryMeta(targetBin, 'swiftc')
          this.logger?.info?.(`[host-screen] compiled macOS native daemon -> ${targetBin}`)
          return targetBin
        } catch (err) {
          lastError = err
          try { rmSync(tmpBin, { force: true }) } catch {}
          this.logger?.warn?.(`[host-screen] ${swiftc} compile failed: ${err instanceof Error ? err.message : String(err)}`)
        }
      }
      throw lastError || new Error('macOS native compile failed')
    }

    const cmakeLists = join(MODULE_ROOT, 'native', 'CMakeLists.txt')
    if (!existsSync(cmakeLists)) return ''
    try {
      await execFileAsync('cmake', ['--version'], { timeout: 3000, windowsHide: true })
    } catch {
      return ''
    }

    this._provisioning = { phase: 'compiling', message: `首次运行：正在编译 ${process.platform} 原生主屏幕引擎…`, error: '' }
    const buildDir = join(tmpdir(), `dsh-hostscreen-build-${process.pid}-${Date.now()}`)
    mkdirSync(buildDir, { recursive: true })
    try {
      await execFileAsync('cmake', ['-S', join(MODULE_ROOT, 'native'), '-B', buildDir, '-DCMAKE_BUILD_TYPE=Release'], {
        timeout: 60_000,
        windowsHide: true,
      })
      const buildArgs = process.platform === 'win32'
        ? ['--build', buildDir, '--config', 'Release', '--target', 'dsh-hostscreen']
        : ['--build', buildDir, '--target', 'dsh-hostscreen', '-j']
      await execFileAsync('cmake', buildArgs, { timeout: 180_000, windowsHide: true })
      const ext = process.platform === 'win32' ? '.exe' : ''
      const builtCandidates = [
        join(buildDir, `dsh-hostscreen${ext}`),
        join(buildDir, 'Release', `dsh-hostscreen${ext}`),
      ]
      const built = builtCandidates.find(p => existsSync(p))
      if (!built) return ''
      const tmpBin = `${targetBin}.tmp-${process.pid}-${Date.now()}`
      copyFileSync(built, tmpBin)
      if (process.platform !== 'win32') chmodSync(tmpBin, 0o755)
      try { rmSync(targetBin, { force: true }) } catch {}
      renameSync(tmpBin, targetBin)
      this.#writeBinaryMeta(targetBin, 'cmake')
      this.logger?.info?.(`[host-screen] compiled native daemon -> ${targetBin}`)
      return targetBin
    } finally {
      try { rmSync(buildDir, { recursive: true, force: true }) } catch {}
    }
  }

  async #tryDownloadPrebuiltBinary(targetBin) {
    const filename = hostScreenArtifactName(process.platform, process.arch)
    const releaseTag = process.env.BOTSCREEN_HOST_SCREEN_RELEASE_TAG || DEFAULT_HOSTSCREEN_RELEASE_TAG
    const channels = buildMirrorChannels({ releaseTag })
    const ranked = await rankMirrorChannels(channels, {
      probeFile: filename,
      timeoutMs: 2200,
      fetchImpl: this.fetchImpl,
    })
    if (!ranked.some(ch => ch.reachable)) return ''

    this._provisioning = { phase: 'downloading', message: `正在下载预编译主屏幕组件 (${filename})…`, error: '' }
    const dlDir = join(this.cacheRoot, 'downloads')
    mkdirSync(dlDir, { recursive: true })
    const tarPath = join(dlDir, filename)
    await downloadArtifactWithMirrors({
      channels: ranked,
      filename,
      destPath: tarPath,
      connectTimeoutMs: 6000,
      stallTimeoutMs: 12_000,
      fetchImpl: this.fetchImpl,
      logger: this.logger,
      logPrefix: 'host-screen',
      allowReleaseDiscovery: false,
    })
    const extDir = join(dlDir, `extract-${Date.now()}`)
    mkdirSync(extDir, { recursive: true })
    try {
      await execFileAsync('tar', ['-xzf', tarPath, '-C', extDir], { timeout: 30_000, windowsHide: true })
      const ext = process.platform === 'win32' ? '.exe' : ''
      const extracted = join(extDir, `dsh-hostscreen${ext}`)
      if (!existsSync(extracted)) return ''
      if (process.platform !== 'win32') chmodSync(extracted, 0o755)
      try { rmSync(targetBin, { force: true }) } catch {}
      copyFileSync(extracted, targetBin)
      if (process.platform !== 'win32') chmodSync(targetBin, 0o755)
      if (process.platform === 'darwin') {
        try { await execFileAsync('/usr/bin/codesign', ['--force', '--sign', '-', targetBin], { timeout: 15_000 }) } catch {}
      }
      this.#writeBinaryMeta(targetBin, 'prebuilt-download')
      return targetBin
    } finally {
      try { rmSync(extDir, { recursive: true, force: true }) } catch {}
      try { rmSync(tarPath, { force: true }) } catch {}
    }
  }

  acquireTakeover({ clientId, label = 'viewer', force = false } = {}) {
    if (!this.isEnabled()) {
      return { ok: false, status: 403, error: 'host_screen_disabled', holder: null }
    }
    const cid = String(clientId || '').trim() || `anon_${randomUUID().slice(0, 8)}`
    const now = Date.now()
    if (this._holder && this._holder.clientId !== cid && !force) {
      return {
        ok: false,
        status: 409,
        error: 'takeover_locked',
        holder: { ...this._holder },
      }
    }
    const preempted = (this._holder && this._holder.clientId !== cid) ? { ...this._holder } : null
    this._holder = {
      clientId: cid,
      label: String(label || 'viewer').slice(0, 48),
      since: now,
      lastInputAt: now,
    }
    this.#armTakeoverIdleTimer()
    this.#broadcastTakeoverState()
    return {
      ok: true,
      status: 200,
      holder: { ...this._holder },
      ...(preempted ? { preempted } : {}),
    }
  }

  releaseTakeover({ clientId = '', force = false } = {}) {
    if (!this._holder) {
      return { ok: true, status: 200, holder: null }
    }
    if (!force && clientId && this._holder.clientId !== clientId) {
      return {
        ok: false,
        status: 409,
        error: 'not_takeover_holder',
        holder: { ...this._holder },
      }
    }
    this._holder = null
    if (this._takeoverTimer) {
      clearTimeout(this._takeoverTimer)
      this._takeoverTimer = null
    }
    this.#broadcastTakeoverState()
    return { ok: true, status: 200, holder: null }
  }

  async ensureDaemon() {
    if (!this.isEnabled()) {
      const err = new Error('Host screen sharing is disabled on this machine.')
      err.status = 403
      throw err
    }
    if ((this._proc && !this._proc.killed) || this._fallbackDaemon) {
      const ok = await this.#probeHealth(400)
      if (ok) return this.preferredPort
    }
    if (this._startingPromise) return this._startingPromise

    this._startingPromise = this.#spawnDaemon().finally(() => {
      this._startingPromise = null
    })
    return this._startingPromise
  }

  async #spawnFallbackDaemon(cfg, reason = '') {
    this.preferredPort = await allocatePort(this.preferredPort)
    let ffmpegBin = ''
    if (this.source !== 'synthetic' && process.platform === 'win32') {
      ffmpegBin = findFfmpegBinary('', this.cacheRoot)
      if (!ffmpegBin && Date.now() - this._ffmpegDownloadAttemptedAt >= 60_000) {
        this._ffmpegDownloadAttemptedAt = Date.now()
        ffmpegBin = await ensureWindowsFfmpeg({
          cacheRoot: this.cacheRoot,
          logger: this.logger,
          fetchImpl: this.fetchImpl,
        }).catch(() => '')
      }
    }
    const daemon = new FallbackHostScreenDaemon({
      port: this.preferredPort,
      token: this._token,
      fps: cfg.fps,
      bitrateKbps: cfg.bitrateKbps,
      display: cfg.display,
      source: this.source,
      ffmpegBin,
      unavailableReason: reason,
      logger: this.logger,
    })
    const actualPort = await daemon.start()
    this.preferredPort = actualPort
    this._fallbackDaemon = daemon
    this._lastState.backend = daemon.backend
    this._lastState.width = daemon.width
    this._lastState.height = daemon.height
    this._lastState.activeCodec = daemon.activeProfile
    this.logger?.info?.(`[host-screen] started cross-platform fallback daemon (${daemon.backend}) on 127.0.0.1:${actualPort}`)
    return actualPort
  }

  async #spawnDaemon() {
    const cfg = this.getConfig()
    const bin = await this.ensureBinary()
    if (!bin) {
      return this.#spawnFallbackDaemon(cfg, this._provisioning.error || '')
    }
    this.preferredPort = await allocatePort(this.preferredPort)
    const args = [
      '--host', '127.0.0.1',
      '--port', String(this.preferredPort),
      '--token', this._token,
      '--fps', String(cfg.fps),
      '--bitrate', String(cfg.bitrateKbps),
    ]
    if (this.source) {
      args.push('--source', this.source)
    } else if (process.platform === 'linux' && cfg.display) {
      args.push('--display', cfg.display)
    }

    const childEnv = {
      ...process.env,
      ...(process.platform === 'linux' && cfg.display ? { DISPLAY: cfg.display } : {}),
      ...(process.platform === 'linux' && !process.env.XAUTHORITY ? { XAUTHORITY: join(homedir(), '.Xauthority') } : {}),
    }
    const proc = spawn(bin, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: childEnv,
      windowsHide: true,
    })
    this._proc = proc
    proc.stdout?.on('data', (chunk) => {
      const line = String(chunk).trim()
      if (line) this.logger?.info?.(`[host-screen] ${line}`)
    })
    proc.stderr?.on('data', (chunk) => {
      const line = String(chunk).trim()
      if (line) this.logger?.warn?.(`[host-screen] ${line}`)
    })
    proc.on('exit', (code, sig) => {
      if (this._proc === proc) this._proc = null
      this.logger?.info?.(`[host-screen] exited code=${code} sig=${sig}`)
    })

    const deadline = Date.now() + 4500
    while (Date.now() < deadline) {
      if (!this._proc) break
      if (await this.#probeHealth(200)) return this.preferredPort
      await new Promise((r) => setTimeout(r, 15))
    }
    // Native daemon crashed or failed to start (e.g. missing shared lib on another Linux distro) -> fall back seamlessly
    if (this._proc) {
      try { this._proc.kill('SIGTERM') } catch {}
      this._proc = null
    }
    this.logger?.warn?.('[host-screen] native daemon failed to become healthy within 4.5s; switching to cross-platform fallback daemon')
    return this.#spawnFallbackDaemon(cfg, 'native daemon startup failed')
  }

  async #probeHealth(timeoutMs = 500) {
    try {
      const ac = new AbortController()
      const timer = setTimeout(() => ac.abort(), timeoutMs)
      timer.unref?.()
      const res = await fetch(`http://127.0.0.1:${this.preferredPort}/healthz`, { signal: ac.signal })
      clearTimeout(timer)
      if (!res.ok) return false
      const data = await res.json().catch(() => null)
      if (data && typeof data === 'object') {
        this._lastState.backend = String(data.backend || this._lastState.backend || '')
        this._lastState.width = Number(data.width) || this._lastState.width
        this._lastState.height = Number(data.height) || this._lastState.height
        if (data.activeCodec) this._lastState.activeCodec = String(data.activeCodec)
      }
      return true
    } catch {
      return false
    }
  }

  async handleWsUpgrade({ req, socket, head }) {
    const refuse = (status, text) => {
      try {
        socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
        socket.destroy()
      } catch {}
    }

    if (!this.isEnabled()) {
      refuse(403, 'Forbidden')
      return
    }
    if (this._idleTimer) {
      clearTimeout(this._idleTimer)
      this._idleTimer = null
    }

    let port
    try {
      port = await this.ensureDaemon()
    } catch (err) {
      this.logger?.warn?.(`host-screen ws ensure failed: ${err?.message || err}`)
      refuse(err?.status || 503, 'Service Unavailable')
      return
    }

    const url = new URL(req.url || '/', 'http://localhost')
    const clientId = String(url.searchParams.get('clientId') || '').trim() || `hs_${randomUUID().slice(0, 8)}`
    const clientLabel = String(url.searchParams.get('label') || 'viewer').trim()

    let upstream
    try {
      upstream = await connectWebSocket(`ws://127.0.0.1:${port}/ws?token=${encodeURIComponent(this._token)}`, {
        maxPayload: 16 * 1024 * 1024,
      })
    } catch (err) {
      this.logger?.warn?.(`host-screen upstream connect failed: ${err?.message || err}`)
      refuse(502, 'Bad Gateway')
      return
    }

    socket.setNoDelay?.(true)
    const clientWs = acceptUpgrade(req, socket, head, { maxPayload: 16 * 1024 * 1024 })
    if (!clientWs) {
      try { upstream.close(1000, 'upgrade failed') } catch {}
      return
    }

    const entry = { id: clientId, label: clientLabel, ws: clientWs, upstream, rttMs: 0, decodeQueue: 0 }
    this._clients.set(clientId, entry)
    this.#ensureAbrLoop()

    // Send initial takeover_state & clientId assignment
    clientWs.sendBinary(buildCtrlJsonPacket(this._seq++, {
      type: 'takeover_state',
      clientId,
      holder: this._holder ? { ...this._holder } : null,
    }))

    upstream.on('message', (payload, isText) => {
      if (!isText && Buffer.isBuffer(payload)) {
        const parsed = parseDshvPacket(payload)
        if (parsed && parsed.msgType === MSG_TYPE.CTRL_JSON) {
          try {
            const msg = JSON.parse(parsed.payload.toString('utf8'))
            if (msg?.type === 'codec_switch') {
              this._lastState.activeCodec = String(msg.profile || msg.codec || '')
              this._lastState.hw = Boolean(msg.hw)
              this._lastState.width = Number(msg.width) || this._lastState.width
              this._lastState.height = Number(msg.height) || this._lastState.height
              this._lastState.fps = Number(msg.fps) || this._lastState.fps
            } else if (msg?.type === 'hello_ack') {
              this._lastState.width = Number(msg.width) || this._lastState.width
              this._lastState.height = Number(msg.height) || this._lastState.height
              this._lastState.fps = Number(msg.fps) || this._lastState.fps
              this._lastState.backend = String(msg.backend || this._lastState.backend)
            }
          } catch {}
        }
        clientWs.sendBinary(payload)
      } else {
        clientWs.sendText(String(payload))
      }
    })

    clientWs.on('message', (payload, isText) => {
      const text = Buffer.isBuffer(payload) ? payload.toString('utf8') : String(payload)
      let msg = null
      if (isText) {
        try { msg = JSON.parse(text) } catch {}
      } else if (Buffer.isBuffer(payload)) {
        const parsed = parseDshvPacket(payload)
        if (parsed && parsed.msgType === MSG_TYPE.CTRL_JSON) {
          try { msg = JSON.parse(parsed.payload.toString('utf8')) } catch {}
        }
      }
      if (!msg || typeof msg !== 'object') return

      if (msg.type === 'ping') {
        clientWs.sendBinary(buildCtrlJsonPacket(this._seq++, {
          type: 'pong',
          t: msg.t,
          ts: Date.now(),
        }))
        return
      }
      if (msg.type === 'ack_stats') {
        entry.rttMs = Number(msg.rttMs) || entry.rttMs || 0
        entry.decodeQueue = Number(msg.decodeQueue) || 0
        return
      }

      if (msg.type === 'takeover') {
        const res = this.acquireTakeover({
          clientId,
          label: msg.label || clientLabel,
          force: msg.force === true,
        })
        if (!res.ok) {
          clientWs.sendBinary(buildCtrlJsonPacket(this._seq++, {
            type: 'takeover_denied',
            status: res.status,
            error: res.error,
            holder: res.holder,
          }))
        }
        return
      }
      if (msg.type === 'release') {
        this.releaseTakeover({ clientId, force: msg.force === true })
        return
      }
      if (msg.type === 'input') {
        // Security invariant: ignore input unless this client owns the takeover write-lock
        if (!this._holder || this._holder.clientId !== clientId) {
          clientWs.sendBinary(buildCtrlJsonPacket(this._seq++, {
            type: 'takeover_required',
            holder: this._holder ? { ...this._holder } : null,
          }))
          return
        }
        this._holder.lastInputAt = Date.now()
        this.#armTakeoverIdleTimer()
      }

      upstream.sendText(JSON.stringify(msg))
    })

    const cleanup = () => {
      this._clients.delete(clientId)
      if (this._holder && this._holder.clientId === clientId) {
        this.releaseTakeover({ clientId, force: true })
      }
      try { upstream.close(1000, 'client closed') } catch {}
      if (this._clients.size === 0) {
        this.#scheduleIdleSleep()
      }
    }

    clientWs.on('close', cleanup)
    clientWs.on('error', cleanup)
    upstream.on('error', () => {
      try { clientWs.close(1000, 'upstream error') } catch {}
    })
    upstream.on('close', () => {
      try { clientWs.close(1000, 'upstream closed') } catch {}
    })
  }

  #broadcastTakeoverState() {
    const pkt = buildCtrlJsonPacket(this._seq++, {
      type: 'takeover_state',
      holder: this._holder ? { ...this._holder } : null,
    })
    for (const entry of this._clients.values()) {
      try { entry.ws.sendBinary(pkt) } catch {}
    }
  }

  #armTakeoverIdleTimer() {
    if (this._takeoverTimer) clearTimeout(this._takeoverTimer)
    this._takeoverTimer = setTimeout(() => {
      if (this._holder && Date.now() - this._holder.lastInputAt >= this.takeoverIdleReleaseMs) {
        this.releaseTakeover({ force: true })
      }
    }, this.takeoverIdleReleaseMs + 500)
    this._takeoverTimer.unref?.()
  }

  #ensureAbrLoop() {
    if (this._abrTimer) return
    this._liveBitrateKbps = this.getConfig().bitrateKbps
    this._abrTimer = setInterval(() => {
      if (this._clients.size === 0) return
      const cap = this.getConfig().bitrateKbps
      let maxBuffered = 0
      let maxRtt = 0
      let maxDecode = 0
      for (const client of this._clients.values()) {
        maxBuffered = Math.max(maxBuffered, Number(client.ws?.bufferedAmount || 0))
        maxRtt = Math.max(maxRtt, Number(client.rttMs || 0))
        maxDecode = Math.max(maxDecode, Number(client.decodeQueue || 0))
      }
      let next = this._liveBitrateKbps || cap
      if (maxBuffered > 192 * 1024 || maxRtt > 280 || maxDecode > 3) {
        next = Math.max(800, Math.round(next * 0.8))
      } else if (maxBuffered < 48 * 1024 && maxRtt < 120 && maxDecode <= 1) {
        next = Math.min(cap, Math.round(next * 1.08) + 50)
      }
      if (next === this._liveBitrateKbps) return
      this._liveBitrateKbps = next
      const payload = JSON.stringify({ type: 'set_bitrate', kbps: next })
      for (const client of this._clients.values()) {
        try { client.upstream?.sendText(payload) } catch {}
      }
    }, 1000)
    this._abrTimer.unref?.()
  }

  #scheduleIdleSleep() {
    if (this._idleTimer) clearTimeout(this._idleTimer)
    this._idleTimer = setTimeout(() => {
      if (this._clients.size === 0) {
        void this.shutdown()
      }
    }, this.idleSleepMs)
    this._idleTimer.unref?.()
  }

  async shutdown() {
    if (this._abrTimer) {
      clearInterval(this._abrTimer)
      this._abrTimer = null
    }
    if (this._idleTimer) {
      clearTimeout(this._idleTimer)
      this._idleTimer = null
    }
    if (this._takeoverTimer) {
      clearTimeout(this._takeoverTimer)
      this._takeoverTimer = null
    }
    for (const entry of this._clients.values()) {
      try { entry.ws.close(1000, 'shutdown') } catch {}
      try { entry.upstream.close(1000, 'shutdown') } catch {}
    }
    this._clients.clear()
    this._holder = null
    if (this._fallbackDaemon) {
      const fb = this._fallbackDaemon
      this._fallbackDaemon = null
      await fb.stop().catch(() => {})
    }
    if (this._proc) {
      const p = this._proc
      this._proc = null
      try { p.kill('SIGTERM') } catch {}
      setTimeout(() => {
        try { if (!p.killed) p.kill('SIGKILL') } catch {}
      }, 1000).unref?.()
    }
  }
}
