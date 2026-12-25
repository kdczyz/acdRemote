/**
 * macOS Built-in MicroVM Manager (Track 1B — Apple Virtualization.framework).
 *
 * Provides a zero-external-dependency, zero-TCC-popup, zero-focus-stealing virtual desktop
 * backend on macOS (Apple Silicon arm64 & Intel x86_64):
 * - Auto-detects `darwin` + `arm64`/`x64` + macOS >= 13 (Darwin >= 22)
 * - Lazily downloads & verifies `dsh-botvm` (if not bundled) and Linux MicroVM image
 *   via built-in China domestic + International dual mirror channels
 * - Mounts plugin's `botscreen/` code read-only via VirtioFS (instant plugin updates, no image rebuild)
 * - Mounts `~/.dsh/botmode/screens` read-write via VirtioFS (profiles/downloads/artifacts stay on macOS)
 * - Bridges `127.0.0.1:<port>` <-> VM `AF_VSOCK:6200` deterministically (no DHCP IP probing)
 * - Two-stage automatic idle resource reclamation:
 *     1) `SIGUSR1` -> Virtio memory balloon shrink when all screens are stopped
 *     2) `SIGTERM` -> Graceful VM poweroff after idle timeout -> 0 MB RAM / 0% CPU on macOS
 */
import { execFile, execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
  closeSync,
} from 'node:fs'
import os, { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

import {
  DEFAULT_ARTIFACTS,
  DEFAULT_VM_RELEASE_TAG,
  buildMirrorChannels,
  downloadArtifactWithMirrors,
  fetchVmManifest,
  probeMirrors,
  rankMirrorChannels,
  summarizeMirrorProbe,
} from './mac-vm-mirrors.js'

const execFileAsync = promisify(execFile)
const __dirname = dirname(fileURLToPath(import.meta.url))
// Bump whenever `dsh-botvm` ships a required fix (1.0.1 fixes non-blocking VsockProxy EAGAIN drops)
const REQUIRED_RUNNER_VERSION = '1.0.1'

const DEFAULT_ENTITLEMENTS_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
    <key>com.apple.security.hypervisor</key>
    <true/>
</dict>
</plist>
`

export function detectMacVmSupport({
  platform = os.platform(),
  arch = os.arch(),
  release = os.release(),
} = {}) {
  const isMac = platform === 'darwin'
  const darwinMajor = Number.parseInt(String(release || '').split('.')[0] || '0', 10) || 0
  const supportedArch = arch === 'arm64' || arch === 'x64'
  const vmArch = arch === 'arm64' ? 'arm64' : 'amd64'

  if (!isMac) {
    return { isMac: false, supported: false, platform, arch, vmArch, darwinMajor, reason: 'not-darwin' }
  }
  if (!supportedArch) {
    return {
      isMac: true,
      supported: false,
      platform,
      arch,
      vmArch,
      darwinMajor,
      reason: `不支持的 macOS CPU 架构: ${arch}（仅支持 arm64 / x64）`,
    }
  }
  if (darwinMajor > 0 && darwinMajor < 22) {
    return {
      isMac: true,
      supported: false,
      platform,
      arch,
      vmArch,
      darwinMajor,
      reason: `内置轻量 MicroVM 需要 macOS 13 (Ventura, Darwin 22) 及以上版本（当前 Darwin ${darwinMajor}）`,
    }
  }
  return {
    isMac: true,
    supported: true,
    platform,
    arch,
    vmArch,
    darwinMajor,
    reason: '',
  }
}

/**
 * Parse macOS `vm_stat` output using Activity Monitor / Linux `MemAvailable` semantics.
 *
 * In XNU, `Pages purgeable` is already a subset of `Anonymous pages` / `Pages inactive`,
 * so summing `free + inactive + speculative + purgeable` double-counts purgeable pages.
 * Real non-reclaimable memory used is:
 *   App Memory (Anonymous - Purgeable) + Wired + Compressed (Pages occupied by compressor)
 * and available memory is `totalBytes - usedBytes` (equivalent to free + speculative + file-backed cache + purgeable).
 */
export function parseMacVmStat(vmStatText, totalBytes, { arch = os.arch() } = {}) {
  const text = String(vmStatText || '')
  const pageMatch = text.match(/page size of (\d+) bytes/i)
  const defaultPageSize = arch === 'arm64' ? 16384 : 4096
  const pageSize = pageMatch ? (Number.parseInt(pageMatch[1], 10) || defaultPageSize) : defaultPageSize

  const readPages = (label) => {
    const escaped = label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const m = text.match(new RegExp(`^\\s*["']?${escaped}["']?:\\s+(\\d+)`, 'im'))
    return m ? Number.parseInt(m[1], 10) : null
  }

  const freePages = readPages('Pages free') ?? 0
  const inactivePages = readPages('Pages inactive') ?? 0
  const speculativePages = readPages('Pages speculative') ?? 0
  const wiredPages = readPages('Pages wired down') ?? 0
  const purgeablePages = readPages('Pages purgeable') ?? 0
  const compressedPages = readPages('Pages occupied by compressor') ?? 0
  const anonymousPages = readPages('Anonymous pages')

  const freeBytes = freePages * pageSize
  let usedBytes
  let availBytes
  if (anonymousPages !== null) {
    const appPages = Math.max(0, anonymousPages - purgeablePages)
    const usedPages = appPages + wiredPages + compressedPages
    usedBytes = Math.min(totalBytes, usedPages * pageSize)
    availBytes = Math.max(0, totalBytes - usedBytes)
  } else {
    availBytes = Math.min(totalBytes, (freePages + inactivePages + speculativePages) * pageSize)
    usedBytes = Math.max(0, totalBytes - availBytes)
  }

  return {
    pageSize,
    totalBytes,
    usedBytes,
    freeBytes,
    availBytes,
  }
}

/**
 * Parse `sysctl -n vm.swapusage` output, e.g.:
 *   `total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)`
 */
export function parseMacSwapUsage(swapText) {
  const text = String(swapText || '')
  const multipliers = {
    B: 1,
    K: 1024,
    M: 1024 * 1024,
    G: 1024 * 1024 * 1024,
    T: 1024 * 1024 * 1024 * 1024,
  }
  const readField = (name) => {
    const m = text.match(new RegExp(`${name}\\s*=\\s*([0-9]+(?:\\.[0-9]+)?)\\s*([BKMGT]?)`, 'i'))
    if (!m) return 0
    const val = Number.parseFloat(m[1])
    if (!Number.isFinite(val) || val <= 0) return 0
    const unit = (m[2] || 'M').toUpperCase()
    return Math.floor(val * (multipliers[unit] || multipliers.M))
  }
  const swapTotalBytes = readField('total')
  const swapUsedBytes = readField('used')
  const swapFreeBytes = readField('free') || Math.max(0, swapTotalBytes - swapUsedBytes)
  return { swapTotalBytes, swapUsedBytes, swapFreeBytes }
}

/**
 * Accurate macOS host memory telemetry using `sysctl` + `vm_stat` + `vm.swapusage`.
 * Unlike `os.freemem()` (which excludes file-backed cache/purgeable pages and looks artificially tiny on macOS),
 * this reflects real available memory comparable to Activity Monitor and Linux `MemAvailable`.
 */
export function collectMacHostMemory() {
  try {
    const totalRaw = execFileSync('sysctl', ['-n', 'hw.memsize'], { encoding: 'utf8', timeout: 2500 }).trim()
    const totalBytes = Number.parseInt(totalRaw, 10) || os.totalmem()
    const vmStat = execFileSync('vm_stat', [], { encoding: 'utf8', timeout: 2500 })
    const parsed = parseMacVmStat(vmStat, totalBytes)
    let swap = { swapTotalBytes: 0, swapUsedBytes: 0, swapFreeBytes: 0 }
    try {
      const swapRaw = execFileSync('sysctl', ['-n', 'vm.swapusage'], { encoding: 'utf8', timeout: 2500 })
      swap = parseMacSwapUsage(swapRaw)
    } catch { /* swap telemetry is optional */ }
    const availBytes = parsed.availBytes > 0 ? parsed.availBytes : os.freemem()
    return {
      totalBytes,
      usedBytes: Math.max(0, totalBytes - availBytes),
      freeBytes: parsed.freeBytes,
      availBytes,
      swapTotalBytes: swap.swapTotalBytes,
      swapUsedBytes: swap.swapUsedBytes,
      ok: true,
    }
  } catch {
    const totalBytes = os.totalmem()
    const freeBytes = os.freemem()
    return {
      totalBytes,
      usedBytes: Math.max(0, totalBytes - freeBytes),
      freeBytes,
      availBytes: freeBytes,
      swapTotalBytes: 0,
      swapUsedBytes: 0,
      ok: false,
    }
  }
}

/**
 * Find macOS local processes listening on `port` that belong to `dsh-botvm` or `botscreen`.
 */
export function findMacGatewayPidsOnPort(port, hintedPid = 0) {
  const pids = new Set()
  const isTargetProc = (pid) => {
    try {
      const cmd = execFileSync('ps', ['-p', String(pid), '-o', 'command='], {
        encoding: 'utf8',
        timeout: 2500,
      })
      return cmd.includes('dsh-botvm') || cmd.includes('botscreen') || cmd.includes('uvicorn')
    } catch {
      return false
    }
  }
  if (hintedPid > 0 && isTargetProc(hintedPid)) pids.add(hintedPid)
  try {
    const raw = execFileSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN', '-t'], {
      encoding: 'utf8',
      timeout: 3000,
    })
    for (const line of raw.split(/\s+/)) {
      const pid = Number.parseInt(line.trim(), 10)
      if (Number.isFinite(pid) && pid > 0 && pid !== process.pid && isTargetProc(pid)) {
        pids.add(pid)
      }
    }
  } catch { /* ignore when port unused or lsof unavailable */ }
  return [...pids]
}

function isPidAlive(pid) {
  if (!Number.isFinite(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

function readPidFile(pidFile) {
  try {
    const n = Number.parseInt(readFileSync(pidFile, 'utf8').trim(), 10)
    return Number.isFinite(n) && n > 0 ? n : 0
  } catch {
    return 0
  }
}

function ensureEntitlementsPlist(pluginRoot, vmRoot) {
  const bundled = join(pluginRoot, 'bin', 'darwin-universal', 'entitlements.plist')
  if (existsSync(bundled)) return bundled
  const fallback = join(vmRoot, 'bin', 'entitlements.plist')
  mkdirSync(dirname(fallback), { recursive: true })
  if (!existsSync(fallback)) {
    writeFileSync(fallback, DEFAULT_ENTITLEMENTS_PLIST, 'utf8')
  }
  return fallback
}

function ensureVirtualizationSignature(binPath, pluginRoot, vmRoot, logger) {
  if (os.platform() !== 'darwin') return true
  try {
    const out = execFileSync('/usr/bin/codesign', ['-d', '--entitlements', ':-', binPath], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5000,
    })
    if (out.includes('com.apple.security.virtualization')) {
      return true
    }
  } catch { /* unsigned or missing entitlement -> ad-hoc sign below */ }

  const plist = ensureEntitlementsPlist(pluginRoot, vmRoot)
  try {
    execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', '--entitlements', plist, binPath], {
      stdio: 'ignore',
      timeout: 10_000,
    })
    logger?.info?.(`mac-vm: ad-hoc signed ${binPath} with Virtualization.framework entitlement`)
    return true
  } catch (error) {
    logger?.warn?.(`mac-vm: codesign failed for ${binPath}: ${error instanceof Error ? error.message : String(error)}`)
    return false
  }
}

function cloneRootfsCopyOnWrite(srcPath, dstPath) {
  mkdirSync(dirname(dstPath), { recursive: true })
  if (os.platform() === 'darwin') {
    try {
      // APFS clonefile (instant, zero extra disk blocks until modified)
      execFileSync('/bin/cp', ['-c', srcPath, dstPath], { stdio: 'ignore', timeout: 30_000 })
      return
    } catch { /* fallback to regular copy on non-APFS volumes */ }
  }
  copyFileSync(srcPath, dstPath)
}

export class MacVmManager {
  #pluginRoot
  #botscreenRoot
  #dataRoot
  #vmRoot
  #explicitVmRoot
  #logger
  #platformInfo
  #explicitVmBin
  #mirrorChannels
  #fetchImpl
  #skipMirrorProbe
  #balloonIdleSec
  #idleStopSec
  #idleCheckIntervalMs
  #pid = 0
  #activePort = 6200
  #lastActivityAt = Date.now()
  #zeroScreensSince = 0
  #balloonShrunk = false
  #balloonRestoringUntil = 0
  #idleTimer = null
  #lastMirrorProbe = null
  #provisioning = {
    phase: 'idle', // idle | probing_mirrors | downloading | verifying | extracting | signing | booting | ready | error
    artifact: '',
    mirrorName: '',
    mirrorRegion: '',
    mirrorLatencyMs: null,
    downloadedBytes: 0,
    totalBytes: 0,
    percent: null,
    speedBps: 0,
    etaSec: null,
    attempt: 0,
    message: '',
    mirrors: [],
    error: '',
    updatedAt: 0,
  }

  constructor({
    pluginRoot = resolve(__dirname, '..'),
    botscreenRoot = '',
    dataRoot = '',
    logDir = '',
    vmRoot = '',
    vmBin = '',
    logger = null,
    platformInfo = null,
    mirrorChannels = null,
    fetchImpl = fetch,
    skipMirrorProbe = false,
    balloonIdleSec = undefined,
    idleStopSec = undefined,
    idleCheckIntervalMs = 15_000,
  } = {}) {
    this.#pluginRoot = resolve(pluginRoot)
    this.#botscreenRoot = resolve(botscreenRoot || this.#pluginRoot)
    const baseDir = logDir || join(homedir(), '.dsh', 'botmode')
    this.#dataRoot = resolve(dataRoot || process.env.BOTSCREEN_DATA_ROOT || join(baseDir, 'screens'))
    this.#explicitVmRoot = Boolean(vmRoot || process.env.BOTSCREEN_VM_ROOT)
    this.#vmRoot = resolve(vmRoot || process.env.BOTSCREEN_VM_ROOT || join(baseDir, 'vm'))
    this.#explicitVmBin = String(vmBin || process.env.BOTSCREEN_VM_BIN || '').trim()
    this.#logger = logger
    this.#platformInfo = platformInfo || detectMacVmSupport()
    this.#mirrorChannels = mirrorChannels
    this.#fetchImpl = fetchImpl
    this.#skipMirrorProbe = Boolean(skipMirrorProbe)
    this.#balloonIdleSec = Number.isFinite(balloonIdleSec)
      ? Math.max(0, balloonIdleSec)
      : Math.max(0, Number.parseInt(process.env.BOTSCREEN_VM_BALLOON_IDLE_SEC || '30', 10) || 30)
    this.#idleStopSec = Number.isFinite(idleStopSec)
      ? Math.max(0, idleStopSec)
      : Math.max(0, Number.parseInt(process.env.BOTSCREEN_VM_IDLE_STOP_SEC || '300', 10) || 300)
    this.#idleCheckIntervalMs = Math.max(50, idleCheckIntervalMs)
  }

  platformInfo() {
    return { ...this.#platformInfo }
  }

  canAutoStart() {
    return Boolean(this.#platformInfo.supported)
  }

  async probeMirrors({ timeoutMs = 3500 } = {}) {
    const result = await probeMirrors({
      releaseTag: this.#releaseTag(),
      probeFile: 'manifest.json',
      timeoutMs,
      channels: this.#mirrorChannels,
      fetchImpl: this.#fetchImpl,
    })
    this.#lastMirrorProbe = result
    if (this.#provisioning) {
      this.#setProvisioning({ mirrors: result.mirrors })
    }
    return result
  }

  vmRoot() {
    return this.#vmRoot
  }

  #resolveRunningPid(port = this.#activePort) {
    if (isPidAlive(this.#pid)) return this.#pid
    const pidFile = this.#pidFileFor(port)
    const filePid = readPidFile(pidFile)
    if (isPidAlive(filePid)) {
      this.#pid = filePid
      return filePid
    }
    if (os.platform() === 'darwin' && port > 0) {
      const found = findMacGatewayPidsOnPort(port)[0] || 0
      if (isPidAlive(found)) {
        this.#pid = found
        return found
      }
    }
    return 0
  }

  isRunning(port = this.#activePort) {
    return this.#resolveRunningPid(port) > 0
  }

  isBalloonShrunk() {
    return this.#balloonShrunk || Date.now() < this.#balloonRestoringUntil
  }

  #pidFileFor(port) {
    return join(this.#vmRoot, 'instances', `port-${port}`, 'vm.pid')
  }

  #consoleLogFor(port) {
    return join(this.#vmRoot, 'instances', `port-${port}`, 'console.log')
  }

  #instanceRootfsFor(port) {
    return join(this.#vmRoot, 'instances', `port-${port}`, 'rootfs.img')
  }

  #mountMetaPathFor(port) {
    return join(this.#vmRoot, 'instances', `port-${port}`, 'mount-meta.json')
  }

  #currentMountSignature() {
    let ino = 0
    try {
      const target = existsSync(join(this.#botscreenRoot, 'botscreen'))
        ? join(this.#botscreenRoot, 'botscreen')
        : this.#botscreenRoot
      ino = Number(statSync(target).ino || 0)
    } catch {
      ino = 0
    }
    return { botscreenRoot: this.#botscreenRoot, ino }
  }

  isMountStale(port = this.#activePort) {
    try {
      const metaPath = this.#mountMetaPathFor(port)
      if (!existsSync(metaPath)) {
        // An already-running VM without mount-meta.json predates plugin upgrade tracking
        // and may be holding a deleted VirtioFS directory inode (causing black screen).
        return this.isRunning(port)
      }
      const saved = JSON.parse(readFileSync(metaPath, 'utf8'))
      const cur = this.#currentMountSignature()
      if (saved?.botscreenRoot && saved.botscreenRoot !== cur.botscreenRoot) return true
      if (saved?.ino && cur.ino && saved.ino !== cur.ino) return true
      return false
    } catch {
      return false
    }
  }

  #releaseTag() {
    return process.env.BOTSCREEN_VM_RELEASE_TAG || DEFAULT_VM_RELEASE_TAG
  }

  #imageDir() {
    return join(this.#vmRoot, 'images', `${this.#releaseTag()}-${this.#platformInfo.vmArch}`)
  }

  #setProvisioning(patch) {
    this.#provisioning = {
      ...this.#provisioning,
      ...patch,
      updatedAt: Date.now(),
    }
  }

  resolveBundledRunnerBin() {
    if (this.#explicitVmBin && existsSync(this.#explicitVmBin)) {
      return this.#explicitVmBin
    }
    // macOS: prefer the runner cached under the user data dir (~/.dsh/botmode/vm/bin).
    // A freshly (re)created inode inside a Gatekeeper-quarantined workspace
    // (e.g. re-extracted/updated plugin bundle) can carry an untrusted
    // com.apple.provenance that makes the Virtualization.framework binary hang
    // silently at exec — healthz never comes up and boot times out. The cached
    // runner lives in the user data dir with a stable, already-trusted inode,
    // so it is immune to plugin reinstalls. Fall back to the bundled copy when
    // no valid cached runner exists.
    if (os.platform() === 'darwin') {
      const cached = join(this.#vmRoot, 'bin', 'dsh-botvm')
      const marker = join(this.#vmRoot, 'bin', '.runner.json')
      if (existsSync(cached) && existsSync(marker)) {
        try {
          const meta = JSON.parse(readFileSync(marker, 'utf8'))
          if (meta?.minVersion === REQUIRED_RUNNER_VERSION) return cached
        } catch { /* stale or unreadable -> fall through to bundled */ }
      }
    }
    const bundledCandidates = [
      join(this.#pluginRoot, 'bin', 'darwin-universal', 'dsh-botvm'),
      join(this.#pluginRoot, 'bin', `darwin-${this.#platformInfo.arch}`, 'dsh-botvm'),
    ]
    const bundled = bundledCandidates.find(p => existsSync(p))
    if (bundled) return bundled

    const cached = join(this.#vmRoot, 'bin', 'dsh-botvm')
    const marker = join(this.#vmRoot, 'bin', '.runner.json')
    if (existsSync(cached) && existsSync(marker)) {
      try {
        const meta = JSON.parse(readFileSync(marker, 'utf8'))
        if (meta?.minVersion === REQUIRED_RUNNER_VERSION) return cached
      } catch { /* stale or unreadable -> trigger clean re-download */ }
    }
    return ''
  }

  #isValidImageDir(dir) {
    return Boolean(
      dir
      && existsSync(join(dir, '.ready.json'))
      && existsSync(join(dir, 'vmlinuz'))
      && existsSync(join(dir, 'rootfs.img')),
    )
  }

  #findReusableImageDir() {
    const primary = this.#imageDir()
    if (this.#isValidImageDir(primary)) return primary

    const archSuffix = `-${this.#platformInfo.vmArch}`
    const scanRoots = [this.#vmRoot]
    if (!this.#explicitVmRoot) {
      const defaults = [
        resolve(join(homedir(), '.dsh', 'botmode', 'vm')),
        resolve(join(homedir(), '.dsh', 'vm')),
      ]
      for (const candidate of defaults) {
        if (!scanRoots.includes(candidate)) scanRoots.push(candidate)
      }
    }

    for (const root of scanRoots) {
      const exact = join(root, 'images', `${this.#releaseTag()}${archSuffix}`)
      if (this.#isValidImageDir(exact)) return exact
      const imagesRoot = join(root, 'images')
      if (!existsSync(imagesRoot)) continue
      try {
        const entries = readdirSync(imagesRoot)
          .filter(name => name.endsWith(archSuffix))
          .sort()
          .reverse()
        for (const entry of entries) {
          const full = join(imagesRoot, entry)
          if (this.#isValidImageDir(full)) return full
        }
      } catch { /* ignore unreadable dirs */ }
    }
    return ''
  }

  hasCachedImage() {
    return Boolean(this.#findReusableImageDir())
  }

  async #tryLocalDockerBuildImage(tarPath) {
    const buildScript = join(this.#pluginRoot, 'vm-image', 'build-vm-image.sh')
    if (!existsSync(buildScript)) return false
    try {
      await execFileAsync('docker', ['info'], { timeout: 6000 })
    } catch {
      return false
    }
    this.#setProvisioning({
      phase: 'building_local',
      artifact: `botscreen-vm-linux-${this.#platformInfo.vmArch}.tar.gz`,
      message: `远端 Release 资产暂不可用，检测到本机 Docker，正在从内置脚本自动构建 MicroVM 镜像 (${this.#platformInfo.vmArch})…`,
      percent: 10,
      error: '',
    })
    const outDir = dirname(tarPath)
    mkdirSync(outDir, { recursive: true })
    await execFileAsync('bash', [buildScript], {
      cwd: join(this.#pluginRoot, 'vm-image'),
      env: { ...process.env, ARCH: this.#platformInfo.vmArch, OUT_DIR: outDir },
      timeout: 900_000,
    })
    return existsSync(tarPath)
  }

  diagnostics(port = this.#activePort) {
    const running = this.isRunning(port)
    return {
      backend: 'macos-vz-microvm',
      supported: this.#platformInfo.supported,
      platform: this.#platformInfo.platform,
      arch: this.#platformInfo.arch,
      vmArch: this.#platformInfo.vmArch,
      darwinMajor: this.#platformInfo.darwinMajor,
      reason: this.#platformInfo.reason,
      running,
      pid: running ? this.#pid : 0,
      balloonShrunk: this.#balloonShrunk,
      runnerPresent: Boolean(this.resolveBundledRunnerBin()),
      imageCached: this.hasCachedImage(),
      vmRoot: this.#vmRoot,
      idleStopSec: this.#idleStopSec,
      balloonIdleSec: this.#balloonIdleSec,
      provisioning: { ...this.#provisioning },
      mirrors: this.#lastMirrorProbe?.mirrors || this.#provisioning?.mirrors || [],
    }
  }

  /**
   * Called by ScreenBridge on every active API / takeover / Agent call to keep VM warm
   * and immediately expand the Virtio memory balloon back to active capacity if shrunk.
   */
  touchActivity(port = this.#activePort) {
    this.#lastActivityAt = Date.now()
    this.#zeroScreensSince = 0
    const pid = this.#resolveRunningPid(port)
    if (this.#balloonShrunk && pid > 0) {
      try {
        process.kill(pid, 'SIGUSR2')
        this.#balloonShrunk = false
        this.#balloonRestoringUntil = Date.now() + 3000
        this.#logger?.debug?.(`mac-vm: restored active memory balloon (pid=${pid})`)
      } catch { /* ignore */ }
    }
  }

  /**
   * Ensure the Virtio memory balloon is deflated back to active capacity and WAIT until
   * guest `/proc/meminfo` reflects reclaimed headroom before launching a virtual screen.
   * Prevents false 409 `MemoryBlocked` errors caused by the async balloon deflate race.
   */
  async ensureActiveMemory({
    port = this.#activePort,
    memoryProbe = null,
    minAvailableMb = 0,
    timeoutMs = 6000,
    pollIntervalMs = 120,
    force = false,
  } = {}) {
    this.#lastActivityAt = Date.now()
    this.#zeroScreensSince = 0
    const pid = this.#resolveRunningPid(port)
    if (!pid) {
      return { restored: false, waitedMs: 0, availableMb: null, blocker: null }
    }
    const restoring = Date.now() < this.#balloonRestoringUntil
    if (!this.#balloonShrunk && !restoring && !force) {
      return { restored: false, waitedMs: 0, availableMb: null, blocker: null }
    }

    const startedAt = Date.now()
    let signaled = restoring
    if (this.#balloonShrunk || force) {
      try {
        process.kill(pid, 'SIGUSR2')
        signaled = true
        this.#balloonShrunk = false
        this.#balloonRestoringUntil = Date.now() + 3000
        this.#logger?.info?.(`mac-vm: restoring active memory balloon before screen start (pid=${pid}, force=${force})`)
      } catch {
        return { restored: false, waitedMs: 0, availableMb: null, blocker: null }
      }
    }

    if (typeof memoryProbe !== 'function') {
      const waitMs = Math.min(250, Math.max(0, timeoutMs))
      if (waitMs > 0) await new Promise(r => setTimeout(r, waitMs))
      this.#balloonRestoringUntil = 0
      return { restored: signaled, waitedMs: Date.now() - startedAt, availableMb: null, blocker: null }
    }

    const deadline = startedAt + Math.max(200, timeoutMs)
    const stepMs = Math.max(40, Math.min(400, pollIntervalMs))
    let lastAvail = null
    let lastBlocker = null
    while (Date.now() < deadline) {
      this.#lastActivityAt = Date.now()
      this.#zeroScreensSince = 0
      try {
        const probe = await memoryProbe()
        if (probe && typeof probe === 'object') {
          const avail = probe.availableMb ?? probe.available_mb ?? probe.memory?.available_mb ?? null
          const blocker = probe.blocker ?? probe.memory?.blocker ?? null
          lastAvail = Number.isFinite(Number(avail)) ? Number(avail) : null
          lastBlocker = blocker || null
          const enoughMb = minAvailableMb <= 0 || (lastAvail !== null && lastAvail >= minAvailableMb)
          if (!lastBlocker && enoughMb) {
            this.#balloonRestoringUntil = 0
            return {
              restored: signaled,
              waitedMs: Date.now() - startedAt,
              availableMb: lastAvail,
              blocker: null,
            }
          }
        }
      } catch { /* retry until deadline */ }
      await new Promise(r => setTimeout(r, stepMs))
    }

    this.#balloonRestoringUntil = 0
    return {
      restored: signaled,
      waitedMs: Date.now() - startedAt,
      availableMb: lastAvail,
      blocker: lastBlocker,
    }
  }

  /**
   * Ensure both `dsh-botvm` binary and arch-matched Linux MicroVM image exist locally.
   * Downloads missing artifacts lazily via built-in CN domestic + Global international mirrors.
   */
  async ensureAssets() {
    if (!this.#platformInfo.supported) {
      throw new Error(this.#platformInfo.reason || '当前平台不支持 macOS MicroVM')
    }
    mkdirSync(join(this.#vmRoot, 'bin'), { recursive: true })
    mkdirSync(join(this.#vmRoot, 'downloads'), { recursive: true })

    let runnerBin = this.resolveBundledRunnerBin()
    const imageReady = this.hasCachedImage()

    if (!runnerBin || !imageReady) {
      this.#setProvisioning({ phase: 'probing_mirrors', message: '正在测速选择最快的国内/海外镜像源…', error: '', percent: 0 })
      const baseChannels = buildMirrorChannels({
        releaseTag: this.#releaseTag(),
        channels: this.#mirrorChannels,
      })
      const ranked = await rankMirrorChannels(baseChannels, {
        probeFile: 'manifest.json',
        skipProbe: this.#skipMirrorProbe,
        fetchImpl: this.#fetchImpl,
      })
      const mirrorSummary = summarizeMirrorProbe(ranked)
      this.#lastMirrorProbe = {
        releaseTag: this.#releaseTag(),
        testedAt: new Date().toISOString(),
        fastest: mirrorSummary.find(m => m.reachable) || null,
        mirrors: mirrorSummary,
      }
      this.#setProvisioning({
        phase: 'probing_mirrors',
        message: this.#lastMirrorProbe.fastest
          ? `测速完成，已优选 ${this.#lastMirrorProbe.fastest.name} (${this.#lastMirrorProbe.fastest.latencyMs}ms)`
          : '镜像测速完成，开始拉取镜像清单…',
        mirrors: mirrorSummary,
      })
      const { manifest } = await fetchVmManifest({
        channels: ranked,
        fetchImpl: this.#fetchImpl,
        logger: this.#logger,
      })
      const artifacts = manifest?.artifacts || DEFAULT_ARTIFACTS

      // 1. Download `dsh-botvm` universal binary if not bundled in plugin
      if (!runnerBin) {
        const runnerSpec = artifacts.runner_universal || DEFAULT_ARTIFACTS.runner_universal
        const tarPath = join(this.#vmRoot, 'downloads', runnerSpec.filename)
        await downloadArtifactWithMirrors({
          channels: ranked,
          filename: runnerSpec.filename,
          destPath: tarPath,
          expectedSha256: runnerSpec.sha256 || '',
          expectedSize: runnerSpec.size || 0,
          fetchImpl: this.#fetchImpl,
          logger: this.#logger,
          onProgress: (p) => this.#setProvisioning(p),
        })
        this.#setProvisioning({ phase: 'extracting', artifact: runnerSpec.filename, percent: 100 })
        const binDir = join(this.#vmRoot, 'bin')
        await execFileAsync('tar', ['-xzf', tarPath, '-C', binDir], { timeout: 60_000 })
        rmSync(tarPath, { force: true })
        runnerBin = join(binDir, 'dsh-botvm')
        if (!existsSync(runnerBin)) {
          throw new Error(`解压 ${runnerSpec.filename} 后未找到 dsh-botvm 可执行文件`)
        }
        chmodSync(runnerBin, 0o755)
        writeFileSync(
          join(binDir, '.runner.json'),
          JSON.stringify({
            minVersion: REQUIRED_RUNNER_VERSION,
            releaseTag: this.#releaseTag(),
            sha256: runnerSpec.sha256 || '',
            installedAt: new Date().toISOString(),
          }, null, 2),
          'utf8',
        )
      }

      // 2. Download arch-matched Linux MicroVM image (arm64 / amd64)
      if (!imageReady) {
        const imgKey = `image_${this.#platformInfo.vmArch}`
        const imgSpec = artifacts[imgKey] || DEFAULT_ARTIFACTS[imgKey]
        if (!imgSpec) {
          throw new Error(`镜像清单缺少架构 ${this.#platformInfo.vmArch} 的制品定义`)
        }
        const tarPath = join(this.#vmRoot, 'downloads', imgSpec.filename)
        try {
          await downloadArtifactWithMirrors({
            channels: ranked,
            filename: imgSpec.filename,
            destPath: tarPath,
            expectedSha256: imgSpec.sha256 || '',
            expectedSize: imgSpec.size || 0,
            fetchImpl: this.#fetchImpl,
            logger: this.#logger,
            onProgress: (p) => this.#setProvisioning(p),
          })
        } catch (dlErr) {
          const canLocalBuild = dlErr?.code === 'RELEASE_ASSETS_MISSING'
          const built = canLocalBuild ? await this.#tryLocalDockerBuildImage(tarPath).catch(() => false) : false
          if (!built) throw dlErr
        }
        this.#setProvisioning({ phase: 'extracting', artifact: imgSpec.filename, percent: 100 })
        const targetDir = this.#imageDir()
        const stagingDir = `${targetDir}.tmp-${Date.now()}`
        mkdirSync(stagingDir, { recursive: true })
        try {
          await execFileAsync('tar', ['-xzf', tarPath, '-C', stagingDir], { timeout: 180_000 })
          if (!existsSync(join(stagingDir, 'vmlinuz')) || !existsSync(join(stagingDir, 'rootfs.img'))) {
            throw new Error(`镜像包 ${imgSpec.filename} 缺少 vmlinuz 或 rootfs.img`)
          }
          writeFileSync(
            join(stagingDir, '.ready.json'),
            JSON.stringify({
              releaseTag: this.#releaseTag(),
              vmArch: this.#platformInfo.vmArch,
              filename: imgSpec.filename,
              sha256: imgSpec.sha256 || '',
              installedAt: new Date().toISOString(),
            }, null, 2),
            'utf8',
          )
          rmSync(targetDir, { recursive: true, force: true })
          mkdirSync(dirname(targetDir), { recursive: true })
          await execFileAsync('mv', [stagingDir, targetDir], { timeout: 10_000 })
        } catch (err) {
          rmSync(stagingDir, { recursive: true, force: true })
          throw err
        } finally {
          rmSync(tarPath, { force: true })
        }
      }
    }

    // 3. Ensure macOS Virtualization.framework entitlement signature (zero Xcode required)
    this.#setProvisioning({ phase: 'signing', artifact: 'dsh-botvm' })
    chmodSync(runnerBin, 0o755)
    ensureVirtualizationSignature(runnerBin, this.#pluginRoot, this.#vmRoot, this.#logger)

    const imgDir = this.#findReusableImageDir() || this.#imageDir()
    return {
      runnerBin,
      kernelPath: join(imgDir, 'vmlinuz'),
      initrdPath: existsSync(join(imgDir, 'initrd.img')) ? join(imgDir, 'initrd.img') : '',
      baseRootfsPath: join(imgDir, 'rootfs.img'),
    }
  }

  #computeVmSizing() {
    const hostCpus = Math.max(2, (os.cpus() || []).length || 2)
    const defaultCpus = Math.min(4, Math.max(2, Math.floor(hostCpus / 2)))
    const cpus = Math.max(1, Number.parseInt(process.env.BOTSCREEN_VM_CPUS || String(defaultCpus), 10) || defaultCpus)

    // Apple Virtualization.framework lazily demand-pages VM RAM and reclaims idle pages via
    // Virtio memory balloon + Stage 2 auto-poweroff, so giving 2-4 GiB ceiling avoids
    // starving Chromium/multi-bot screens while keeping actual host RSS tiny when idle.
    const hostRamMB = Math.floor(os.totalmem() / (1024 * 1024))
    const autoMemMB = Math.min(4096, Math.max(2048, Math.floor(hostRamMB * 0.25)))
    const memoryMB = Math.max(512, Number.parseInt(process.env.BOTSCREEN_VM_MEMORY_MB || String(autoMemMB), 10) || autoMemMB)
    // Keep idle balloon floor at >=768 MB (guest OS+gateway ~210-250 MB + BOTSCREEN_MIN_FREE_MB=256 MB)
    // so an idle balloon never leaves MemAvailable below the screen start gate.
    const idleMemoryMB = Math.min(
      memoryMB,
      Math.max(512, Number.parseInt(process.env.BOTSCREEN_VM_IDLE_MEMORY_MB || '768', 10) || 768),
    )
    return { cpus, memoryMB, idleMemoryMB }
  }

  /**
   * Ensure the macOS MicroVM is provisioned and running, forwarding `host:port -> guest:6200`.
   */
  async ensureRunning({
    host = '127.0.0.1',
    port = 6200,
    healthProbe = null,
    bootTimeoutMs = 45_000,
  } = {}) {
    this.#activePort = port
    this.touchActivity(port)

    if (typeof healthProbe === 'function') {
      const quick = await healthProbe()
      if (quick?.available) {
        this.#resolveRunningPid(port)
        if (this.isMountStale(port)) {
          this.#logger?.info?.('mac-vm: plugin botscreen directory inode changed after upgrade -> restarting MicroVM to rebind VirtioFS')
          await this.stopVm({ port, timeoutMs: 6000 })
        } else {
          this.#setProvisioning({ phase: 'ready', error: '' })
          this.#ensureIdleReaper(port)
          return { available: true, spawned: false, pid: this.#pid }
        }
      }
    }

    let assets
    try {
      assets = await this.ensureAssets()
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error)
      this.#setProvisioning({ phase: 'error', error: msg })
      throw error
    }

    // Prepare per-port writable CoW rootfs clone
    const instanceRootfs = this.#instanceRootfsFor(port)
    if (!existsSync(instanceRootfs)) {
      cloneRootfsCopyOnWrite(assets.baseRootfsPath, instanceRootfs)
    }

    mkdirSync(this.#dataRoot, { recursive: true })
    const pidFile = this.#pidFileFor(port)
    const consoleLog = this.#consoleLogFor(port)
    mkdirSync(dirname(pidFile), { recursive: true })
    try {
      writeFileSync(this.#mountMetaPathFor(port), JSON.stringify(this.#currentMountSignature()), 'utf8')
    } catch { /* best effort */ }

    // If an old VM process on this port is still alive without responding to healthz, clean it up
    const stalePid = readPidFile(pidFile)
    if (stalePid && isPidAlive(stalePid)) {
      await this.stopVm({ port, timeoutMs: 5000 })
    }

    const { cpus, memoryMB, idleMemoryMB } = this.#computeVmSizing()
    const args = [
      '--kernel', assets.kernelPath,
      ...(assets.initrdPath ? ['--initrd', assets.initrdPath] : []),
      '--rootfs', instanceRootfs,
      '--cpus', String(cpus),
      '--memory-mb', String(memoryMB),
      '--idle-memory-mb', String(idleMemoryMB),
      '--mount', `botscreen:${this.#botscreenRoot}:ro`,
      '--mount', `data:${this.#dataRoot}:rw`,
      '--port-forward', `${host || '127.0.0.1'}:${port}:6200`,
      '--console-log', consoleLog,
      '--pid-file', pidFile,
    ]

    this.#setProvisioning({ phase: 'booting', artifact: 'dsh-botvm', error: '' })
    this.#logger?.info?.(
      `mac-vm: starting MicroVM (${this.#platformInfo.vmArch}, ${cpus} vCPU, ${memoryMB}MB max / ${idleMemoryMB}MB idle) -> ${host}:${port}`,
    )

    const stderrLogPath = join(dirname(pidFile), 'runner.log')
    let stderrFd = null
    try {
      stderrFd = openSync(stderrLogPath, 'a')
    } catch {
      stderrFd = null
    }

    let exitedCode = null
    let spawnError = ''
    let child
    try {
      child = spawn(assets.runnerBin, args, {
        cwd: this.#vmRoot,
        detached: true,
        stdio: stderrFd !== null ? ['ignore', stderrFd, stderrFd] : 'ignore',
      })
      this.#pid = child.pid || 0
      this.#balloonShrunk = false
      child.on('error', (err) => {
        spawnError = err instanceof Error ? err.message : String(err)
      })
      child.on('exit', (code) => {
        exitedCode = code
        if (this.#pid === child.pid) this.#pid = 0
      })
      child.unref()
    } finally {
      if (stderrFd !== null) {
        try { closeSync(stderrFd) } catch { /* ignore */ }
      }
    }

    const deadline = Date.now() + bootTimeoutMs
    while (Date.now() < deadline) {
      if (spawnError) {
        this.#setProvisioning({ phase: 'error', error: spawnError })
        throw new Error(`无法拉起 macOS MicroVM: ${spawnError}`)
      }
      if (exitedCode !== null) {
        const tail = this.#readTail(stderrLogPath) || this.#readTail(consoleLog)
        const msg = `macOS MicroVM 启动后退出 (code=${exitedCode}${tail ? `, ${tail}` : ''})`
        this.#setProvisioning({ phase: 'error', error: msg })
        throw new Error(msg)
      }
      if (typeof healthProbe === 'function') {
        const probe = await healthProbe()
        if (probe?.available) {
          this.#setProvisioning({ phase: 'ready', error: '' })
          this.#ensureIdleReaper(port)
          return { available: true, spawned: true, pid: this.#pid }
        }
      } else if (this.isRunning(port)) {
        this.#setProvisioning({ phase: 'ready', error: '' })
        this.#ensureIdleReaper(port)
        return { available: true, spawned: true, pid: this.#pid }
      }
      await new Promise(r => setTimeout(r, 250))
    }

    const tail = this.#readTail(consoleLog) || this.#readTail(stderrLogPath)
    await this.stopVm({ port, timeoutMs: 5000 }).catch(() => undefined)
    const timeoutMsg = `macOS MicroVM 在 ${Math.round(bootTimeoutMs / 1000)}s 内未就绪（控制台日志: ${consoleLog}${tail ? ` | ${tail}` : ''}）`
    this.#setProvisioning({ phase: 'error', error: timeoutMsg })
    throw new Error(timeoutMsg)
  }

  #readTail(filePath, maxBytes = 600) {
    try {
      return readFileSync(filePath, 'utf8').slice(-maxBytes).trim().split('\n').slice(-4).join(' | ')
    } catch {
      return ''
    }
  }

  #ensureIdleReaper(port) {
    if (this.#idleTimer) return
    if (this.#balloonIdleSec <= 0 && this.#idleStopSec <= 0) return
    this.#idleTimer = setInterval(() => {
      void this.#checkIdleReclaim(port)
    }, this.#idleCheckIntervalMs)
    if (typeof this.#idleTimer.unref === 'function') {
      this.#idleTimer.unref()
    }
  }

  async #checkIdleReclaim(port) {
    if (!this.isRunning(port)) {
      this.#stopIdleReaper()
      return
    }
    // Probe guest gateway active screen count
    let activeScreens = -1
    try {
      const res = await this.#fetchImpl(`http://127.0.0.1:${port}/api/screens`, {
        signal: AbortSignal.timeout(2000),
      })
      if (res.ok) {
        const body = await res.json()
        const screens = Array.isArray(body?.screens) ? body.screens : []
        activeScreens = screens.filter(s => s && s.state && s.state !== 'STOPPED').length
      }
    } catch {
      return
    }

    if (activeScreens > 0 || Date.now() < this.#balloonRestoringUntil) {
      this.#zeroScreensSince = 0
      return
    }

    const now = Date.now()
    if (!this.#zeroScreensSince) {
      this.#zeroScreensSince = now
      return
    }

    const zeroSec = (now - this.#zeroScreensSince) / 1000
    const idleApiSec = (now - this.#lastActivityAt) / 1000
    const effectiveIdleSec = Math.min(zeroSec, idleApiSec)

    // Stage 1: Inflate Virtio memory balloon to return unused Linux RAM to macOS
    if (this.#balloonIdleSec > 0 && !this.#balloonShrunk && effectiveIdleSec >= this.#balloonIdleSec) {
      try {
        process.kill(this.#pid, 'SIGUSR1')
        this.#balloonShrunk = true
        this.#logger?.info?.(`mac-vm: all screens idle for ${Math.round(effectiveIdleSec)}s -> shrinking VM memory balloon`)
      } catch { /* ignore */ }
    }

    // Stage 2: Gracefully power off MicroVM -> 0 MB RAM / 0% CPU on macOS host
    if (this.#idleStopSec > 0 && effectiveIdleSec >= this.#idleStopSec) {
      this.#logger?.info?.(
        `mac-vm: all screens idle for ${Math.round(effectiveIdleSec)}s (>= ${this.#idleStopSec}s) -> stopping MicroVM to reclaim 100% host RAM/CPU`,
      )
      await this.stopVm({ port })
    }
  }

  #stopIdleReaper() {
    if (this.#idleTimer) {
      clearInterval(this.#idleTimer)
      this.#idleTimer = null
    }
  }

  /**
   * Gracefully stop the MicroVM (`SIGTERM` -> ACPI halt -> fallback `SIGKILL`).
   */
  async stopVm({ port = this.#activePort, timeoutMs = 8000 } = {}) {
    this.#stopIdleReaper()
    const pidFile = this.#pidFileFor(port)
    const targetPid = isPidAlive(this.#pid) ? this.#pid : readPidFile(pidFile)
    if (!targetPid || !isPidAlive(targetPid)) {
      this.#pid = 0
      this.#balloonShrunk = false
      return { stopped: true, wasRunning: false }
    }

    try { process.kill(targetPid, 'SIGTERM') } catch { /* ignore */ }

    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (!isPidAlive(targetPid)) break
      await new Promise(r => setTimeout(r, 150))
    }

    if (isPidAlive(targetPid)) {
      try { process.kill(targetPid, 'SIGKILL') } catch { /* ignore */ }
      await new Promise(r => setTimeout(r, 150))
    }

    this.#pid = 0
    this.#balloonShrunk = false
    this.#zeroScreensSince = 0
    this.#setProvisioning({ phase: 'idle', error: '' })
    return { stopped: true, wasRunning: true }
  }
}
