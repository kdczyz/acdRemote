/**
 * Windows Built-in WSL2 MicroVM Manager (Track W1 — Managed Private WSL2 Distro).
 *
 * Provides a zero-Docker, zero-focus-stealing, Home-edition-compatible virtual desktop
 * backend on Windows 10 (2004+, Build >= 19041) and Windows 11 (x64 & arm64):
 * - Auto-detects `win32` + WSL2 readiness (`ready`, `needs_import`, `needs_wsl_update`,
 *   `needs_wsl_install`, `virtualization_disabled`, `unsupported_os`)
 * - Lazily downloads & verifies `botscreen-wsl-linux-{amd64,arm64}.tar.gz` via the shared
 *   China domestic + International dual mirror engine (`vm-mirrors.js`, release tag `wsl-v1`)
 * - Imports an isolated private WSL2 distro (`dsh-botscreen`) in user space (no UAC needed once WSL2 is enabled;
 *   never touches any existing user Ubuntu/Debian distros)
 * - Syncs plugin `botscreen/` Python code into WSL2 ext4 `/opt/dsh-botscreen` via a pure-JS POSIX tar pipe
 *   on upgrade (instant updates, zero image re-download, zero 9P Python slowdown)
 * - Keeps Chromium profiles / Xauthority / fcntl locks on fast ext4 (`/var/lib/dsh-botscreen`) while mapping
 *   user-visible `downloads/`, `artifacts/`, and `audit/` directly to `%USERPROFILE%\.dsh\botmode\screens`
 * - Uses native WSL2 `localhostForwarding` with automatic Node TCP fallback bridge (`127.0.0.1:<port> -> <wslIp>:<port>`)
 * - Two-stage automatic idle resource reclamation:
 *     1) `drop_caches` after all screens are idle >= 15s (returns cached RAM to Windows)
 *     2) `wsl --terminate dsh-botscreen` after idle >= 5min (0 MB RAM / 0% CPU on Windows)
 */
import { createHash } from 'node:crypto'
import { execFile, execFileSync, spawn } from 'node:child_process'
import {
  closeSync,
  createWriteStream,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { createGzip } from 'node:zlib'
import net from 'node:net'
import os, { homedir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

import {
  DEFAULT_WSL_ARTIFACTS,
  DEFAULT_WSL_RELEASE_TAG,
  buildMirrorChannels,
  downloadArtifactWithMirrors,
  fetchVmManifest,
  probeMirrors,
  rankMirrorChannels,
  summarizeMirrorProbe,
} from './vm-mirrors.js'

const execFileAsync = promisify(execFile)
const __dirname = dirname(fileURLToPath(import.meta.url))

export const DEFAULT_WSL_DISTRO = 'dsh-botscreen'
export const MIN_WINDOWS_BUILD = 19041

/**
 * Decode `wsl.exe` stdout/stderr safely across Windows versions.
 * Older `wsl.exe` emits UTF-16LE (with or without BOM, containing interleaved NUL bytes)
 * even when `WSL_UTF8=1` is requested.
 */
export function decodeWslOutput(input) {
  if (input === null || input === undefined) return ''
  if (typeof input === 'string') {
    if (input.includes('\u0000')) {
      return input.replace(/\u0000/g, '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
    }
    return input.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n')
  }
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input)
  if (buf.length === 0) return ''
  const hasUtf16LeBom = buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe
  let nulCount = 0
  const sampleLen = Math.min(buf.length, 128)
  for (let i = 1; i < sampleLen; i += 2) {
    if (buf[i] === 0) nulCount += 1
  }
  const looksUtf16Le = hasUtf16LeBom || (sampleLen >= 4 && nulCount >= Math.floor(sampleLen / 4))
  const text = looksUtf16Le
    ? buf.subarray(hasUtf16LeBom ? 2 : 0).toString('utf16le')
    : buf.toString('utf8')
  return text.replace(/^\uFEFF/, '').replace(/\u0000/g, '').replace(/\r\n/g, '\n')
}

/**
 * Parse Windows build number from `os.release()` (e.g. `10.0.22631` -> `22631`).
 */
export function parseWindowsBuild(release = os.release()) {
  const parts = String(release || '').trim().split('.')
  if (parts.length < 3) return 0
  const build = Number.parseInt(parts[2], 10)
  return Number.isFinite(build) ? build : 0
}

/**
 * Convert a Windows filesystem path (e.g. `C:\Users\Alice\.dsh\botmode\screens`)
 * into a WSL2 drvfs mount path (`/mnt/c/Users/Alice/.dsh/botmode/screens`).
 */
export function winPathToWsl(rawPath) {
  const value = String(rawPath || '').trim()
  if (!value) return ''
  if (value.startsWith('/')) return value
  const normalized = value.replace(/\\/g, '/')
  const match = /^([A-Za-z]):(?:\/(.*))?$/.exec(normalized)
  if (!match) return normalized
  const drive = match[1].toLowerCase()
  const rest = (match[2] || '').replace(/^\/+/, '').replace(/\/+$/, '')
  return rest ? `/mnt/${drive}/${rest}` : `/mnt/${drive}`
}

/**
 * Parse `wsl.exe --list --verbose` output into structured distro records.
 */
export function parseWslListVerbose(rawOutput) {
  const text = decodeWslOutput(rawOutput)
  const lines = text.split('\n').map(l => l.trimEnd()).filter(l => l.trim() !== '')
  const distros = []
  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i]
    // Skip header line ("NAME STATE VERSION" or localized equivalents like "名称 状态 版本")
    if (i === 0 && /\b(NAME|STATE|VERSION)\b/i.test(rawLine) || /^(?:名称|名稱)\s+/u.test(rawLine.trim())) {
      continue
    }
    const isDefault = /^\s*\*/.test(rawLine)
    const cleaned = rawLine.replace(/^\s*\*\s*/, '').trim()
    const match = /^(.+?)\s{2,}(\S+)\s+(\d+)\s*$/.exec(cleaned) || /^(\S+)\s+(\S+)\s+(\d+)\s*$/.exec(cleaned)
    if (!match) continue
    distros.push({
      name: match[1].trim(),
      state: match[2].trim(),
      version: Number.parseInt(match[3], 10) || 0,
      isDefault,
    })
  }
  return distros
}

/**
 * Parse `wsl.exe --version` output (English & Chinese localized Windows builds).
 */
export function parseWslVersionInfo(rawOutput) {
  const text = decodeWslOutput(rawOutput)
  const pick = (re) => {
    const m = re.exec(text)
    return m ? m[1].trim() : ''
  }
  return {
    wslVersion: pick(/(?:WSL\s*(?:version|版本)|WSL\s*バージョン)\s*[:：]\s*([0-9][0-9.\-a-zA-Z]*)/iu),
    kernelVersion: pick(/(?:Kernel\s*version|内核版本|核心版本|カーネル\s*バージョン)\s*[:：]\s*([0-9][0-9.\-a-zA-Z]*)/iu),
    wslgVersion: pick(/(?:WSLg\s*(?:version|版本))\s*[:：]\s*([0-9][0-9.\-a-zA-Z]*)/iu),
  }
}

/**
 * Compute a deterministic SHA-256 fingerprint of a directory tree (skipping `__pycache__` & `.pyc`)
 * so plugin updates are detected immediately without re-downloading the WSL2 rootfs image.
 */
export function computeBotscreenFingerprint(rootDir) {
  const hash = createHash('sha256')
  const files = []
  const walk = (dir) => {
    if (!existsSync(dir)) return
    let entries
    try {
      entries = readdirSync(dir, { withFileTypes: true })
    } catch {
      return
    }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      if (entry.name === '__pycache__' || entry.name === '.DS_Store' || entry.name.endsWith('.pyc')) continue
      const full = join(dir, entry.name)
      if (entry.isDirectory()) {
        walk(full)
      } else if (entry.isFile()) {
        try {
          const st = statSync(full)
          const rel = relative(rootDir, full).replace(/\\/g, '/')
          files.push({ rel, size: st.size, mtimeMs: Math.floor(st.mtimeMs) })
        } catch { /* ignore */ }
      }
    }
  }
  walk(rootDir)
  for (const f of files) {
    hash.update(`${f.rel}:${f.size}:${f.mtimeMs}\n`)
  }
  return {
    fingerprint: files.length > 0 ? hash.digest('hex').slice(0, 24) : '',
    fileCount: files.length,
  }
}

/**
 * Pure-JS POSIX ustar tar archive builder for streaming plugin code (`botscreen/` + `web/`)
 * straight into `wsl.exe -d <distro> -- tar -xf - -C /opt/dsh-botscreen` with zero external tar dependency.
 * Automatically normalizes `.sh` files to LF.
 */
export function createPosixTarBuffer(entries) {
  const blocks = []
  const writeString = (buf, offset, str, len) => {
    const encoded = Buffer.from(str, 'utf8')
    encoded.copy(buf, offset, 0, Math.min(encoded.length, len))
  }
  const writeOctal = (buf, offset, value, len) => {
    const oct = Math.max(0, Math.floor(value)).toString(8).padStart(len - 1, '0')
    writeString(buf, offset, `${oct.slice(-(len - 1))}\0`, len)
  }

  for (const item of entries) {
    const relPath = String(item.path || '').replace(/\\/g, '/').replace(/^\/+/, '')
    if (!relPath) continue
    let data = Buffer.isBuffer(item.content) ? item.content : Buffer.from(item.content || '')
    if (relPath.endsWith('.sh')) {
      data = Buffer.from(data.toString('utf8').replace(/\r\n/g, '\n'), 'utf8')
    }
    const mode = item.mode ?? (relPath.endsWith('.sh') ? 0o755 : 0o644)
    const mtime = Math.floor((item.mtimeMs ?? Date.now()) / 1000)

    const header = Buffer.alloc(512, 0)
    // Split long paths across ustar prefix (155) + name (100)
    let name = relPath
    let prefix = ''
    if (Buffer.byteLength(relPath, 'utf8') > 100) {
      const slashIdx = relPath.lastIndexOf('/')
      if (slashIdx > 0) {
        prefix = relPath.slice(0, slashIdx)
        name = relPath.slice(slashIdx + 1)
      }
    }
    writeString(header, 0, name, 100)
    writeOctal(header, 100, mode, 8)
    writeOctal(header, 108, 0, 8)
    writeOctal(header, 116, 0, 8)
    writeOctal(header, 124, data.length, 12)
    writeOctal(header, 136, mtime, 12)
    header.fill(0x20, 148, 156) // checksum placeholder spaces
    header[156] = 0x30 // '0' regular file
    writeString(header, 257, 'ustar\0', 6)
    writeString(header, 263, '00', 2)
    writeString(header, 265, 'root', 32)
    writeString(header, 297, 'root', 32)
    if (prefix) writeString(header, 345, prefix, 155)

    let checksum = 0
    for (let i = 0; i < 512; i += 1) checksum += header[i]
    const chk = checksum.toString(8).padStart(6, '0')
    writeString(header, 148, `${chk}\0 `, 8)

    blocks.push(header)
    if (data.length > 0) {
      blocks.push(data)
      const rem = data.length % 512
      if (rem !== 0) blocks.push(Buffer.alloc(512 - rem, 0))
    }
  }
  // End-of-archive marker: two 512-byte zero blocks
  blocks.push(Buffer.alloc(1024, 0))
  return Buffer.concat(blocks)
}

function collectDirectoryTarEntries(baseDir, subDirs) {
  const entries = []
  const walk = (absDir, relPrefix) => {
    if (!existsSync(absDir)) return
    let items
    try {
      items = readdirSync(absDir, { withFileTypes: true })
    } catch {
      return
    }
    items.sort((a, b) => a.name.localeCompare(b.name))
    for (const item of items) {
      if (item.name === '__pycache__' || item.name === '.DS_Store' || item.name.endsWith('.pyc')) continue
      const full = join(absDir, item.name)
      const rel = relPrefix ? `${relPrefix}/${item.name}` : item.name
      if (item.isDirectory()) {
        walk(full, rel)
      } else if (item.isFile()) {
        try {
          const st = statSync(full)
          entries.push({
            path: rel,
            content: readFileSync(full),
            mtimeMs: st.mtimeMs,
            mode: item.name.endsWith('.sh') ? 0o755 : 0o644,
          })
        } catch { /* ignore */ }
      }
    }
  }
  for (const sub of subDirs) {
    walk(join(baseDir, sub), sub)
  }
  return entries
}

function defaultRunWslSync(args, { timeoutMs = 8000 } = {}) {
  try {
    const buf = execFileSync('wsl.exe', args, {
      encoding: 'buffer',
      timeout: timeoutMs,
      windowsHide: true,
      env: { ...process.env, WSL_UTF8: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { ok: true, code: 0, stdout: decodeWslOutput(buf), stderr: '' }
  } catch (error) {
    return {
      ok: false,
      code: typeof error?.status === 'number' ? error.status : -1,
      errnoCode: error?.code || '',
      stdout: decodeWslOutput(error?.stdout || ''),
      stderr: decodeWslOutput(error?.stderr || error?.message || ''),
    }
  }
}

async function defaultRunWslAsync(args, { timeoutMs = 30_000, input = null } = {}) {
  if (input !== null && input !== undefined) {
    return new Promise((resolveRun) => {
      const child = spawn('wsl.exe', args, {
        windowsHide: true,
        env: { ...process.env, WSL_UTF8: '1' },
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      const outChunks = []
      const errChunks = []
      let finished = false
      const timer = setTimeout(() => {
        if (finished) return
        finished = true
        try { child.kill('SIGKILL') } catch { /* ignore */ }
        resolveRun({ ok: false, code: -1, stdout: decodeWslOutput(Buffer.concat(outChunks)), stderr: `wsl timeout (${timeoutMs}ms)` })
      }, timeoutMs)
      child.stdout.on('data', c => outChunks.push(c))
      child.stderr.on('data', c => errChunks.push(c))
      child.on('error', (err) => {
        if (finished) return
        finished = true
        clearTimeout(timer)
        resolveRun({ ok: false, code: -1, errnoCode: err?.code || '', stdout: '', stderr: String(err?.message || err) })
      })
      child.on('close', (code) => {
        if (finished) return
        finished = true
        clearTimeout(timer)
        resolveRun({
          ok: code === 0,
          code: code ?? -1,
          stdout: decodeWslOutput(Buffer.concat(outChunks)),
          stderr: decodeWslOutput(Buffer.concat(errChunks)),
        })
      })
      child.stdin.on('error', () => { /* ignore EPIPE */ })
      child.stdin.end(input)
    })
  }
  try {
    const { stdout, stderr } = await execFileAsync('wsl.exe', args, {
      encoding: 'buffer',
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
      env: { ...process.env, WSL_UTF8: '1' },
    })
    return { ok: true, code: 0, stdout: decodeWslOutput(stdout), stderr: decodeWslOutput(stderr) }
  } catch (error) {
    return {
      ok: false,
      code: typeof error?.code === 'number' ? error.code : -1,
      errnoCode: typeof error?.code === 'string' ? error.code : '',
      stdout: decodeWslOutput(error?.stdout || ''),
      stderr: decodeWslOutput(error?.stderr || error?.message || ''),
    }
  }
}

// NOTE: Never match `'wsl.exe --install <Distro>'` from Microsoft's "no installed distributions" help message!
const WSL_NOT_INSTALLED_RE = /(?:0x8007019e|WindowsSubsystemForLinux|not\s+installed|not\s+enabled|未安装适用于\s*Linux|未安裝適用於\s*Linux|没有安装适用于\s*Linux|沒有安裝適用於\s*Linux|子系统未安装|子系統未安裝|未启用|未啟用)/iu
const WSL_VIRT_DISABLED_RE = /(?:0x80370102|HCS_E_HYPERV_NOT_INSTALLED|WSL_E_HYPERV_NOT_INSTALLED|virtual\s+machine\s+platform|nested\s+virtualization|虚拟机平台|虛擬機器平台|嵌套虚拟化|虚拟化|虛擬化|BIOS)/iu
const WSL_KERNEL_UPDATE_RE = /(?:0x800701bc|kernel\s+component|内核组件|核心元件|wsl(?:\.exe)?\s+--update)/iu
const WSL_NO_DISTRO_RE = /(?:no\s+installed\s+distributions|没有已安装的分发|沒有已安裝的發佈)/iu

let _cachedWinRegArch = undefined

/**
 * Detect true Windows host CPU architecture even when running inside an x64-emulated
 * Electron/Node process on Windows 11 ARM64 (where both `os.arch()` and
 * `process.env.PROCESSOR_ARCHITECTURE` report `x64`/`AMD64` and `PROCESSOR_ARCHITEW6432`
 * is unset under 64-bit Prism emulation, while the HKLM Environment registry key always
 * holds the true OS architecture `ARM64` or `AMD64`).
 */
export function resolveWindowsHostArch(arch = os.arch(), env = process.env, { platform = os.platform(), readRegArch = null } = {}) {
  const rawW64 = String(env?.PROCESSOR_ARCHITEW6432 || '').trim().toUpperCase()
  if (rawW64 === 'ARM64') return 'arm64'
  const rawProc = String(env?.PROCESSOR_ARCHITECTURE || '').trim().toUpperCase()
  if (rawProc === 'ARM64') return 'arm64'

  if (typeof readRegArch === 'function') {
    const regVal = String(readRegArch() || '').trim().toUpperCase()
    if (regVal === 'ARM64') return 'arm64'
    if (regVal === 'AMD64' || regVal === 'X64') return 'x64'
  } else if (platform === 'win32') {
    if (_cachedWinRegArch === undefined) {
      _cachedWinRegArch = ''
      try {
        const out = execFileSync(
          'reg.exe',
          ['query', 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment', '/v', 'PROCESSOR_ARCHITECTURE'],
          { encoding: 'utf8', timeout: 2500, windowsHide: true },
        )
        const m = /PROCESSOR_ARCHITECTURE\s+REG_SZ\s+([^\r\n]+)/i.exec(String(out || ''))
        if (m) _cachedWinRegArch = m[1].trim().toUpperCase()
      } catch { /* ignore */ }
    }
    if (_cachedWinRegArch === 'ARM64') return 'arm64'
    if (_cachedWinRegArch === 'AMD64' || _cachedWinRegArch === 'X64') return 'x64'
  }

  if (rawProc === 'AMD64' || rawProc === 'X64') return 'x64'
  return String(arch || os.arch())
}

/**
 * Inspect Windows host + WSL2 readiness synchronously.
 * Injectable `runWslSync` makes all diagnostic branches 100% unit-testable on non-Windows hosts.
 */
export function detectWinVmSupport({
  platform = os.platform(),
  arch = os.arch(),
  release = os.release(),
  env = process.env,
  readRegArch = null,
  distro = process.env.BOTSCREEN_WSL_DISTRO || DEFAULT_WSL_DISTRO,
  runWslSync = defaultRunWslSync,
} = {}) {
  const isWin = platform === 'win32'
  const effectiveArch = isWin ? resolveWindowsHostArch(arch, env, { platform: os.platform(), readRegArch }) : arch
  const buildNumber = parseWindowsBuild(release)
  const supportedArch = effectiveArch === 'x64' || effectiveArch === 'arm64'
  const vmArch = effectiveArch === 'arm64' ? 'arm64' : 'amd64'

  const base = {
    isWin,
    supported: false,
    status: 'not-win32',
    platform,
    arch: effectiveArch,
    vmArch,
    buildNumber,
    distro,
    distroImported: false,
    distroState: '',
    wslVersion: '',
    kernelVersion: '',
    reason: '',
    fixHint: '',
    diagnosticDetail: '',
  }

  if (!isWin) {
    return { ...base, reason: 'not-win32' }
  }
  if (!supportedArch) {
    return {
      ...base,
      status: 'unsupported_arch',
      reason: `不支持的 Windows CPU 架构: ${arch}（仅支持 x64 / arm64）`,
    }
  }
  if (buildNumber > 0 && buildNumber < MIN_WINDOWS_BUILD) {
    return {
      ...base,
      status: 'unsupported_os',
      reason: `Windows 虚拟屏（WSL2）需要 Windows 10 2004 (Build ${MIN_WINDOWS_BUILD}) 或 Windows 11 及以上（当前 Build ${buildNumber}）`,
      fixHint: '请升级 Windows 至 10 2004+ / Windows 11，或在设置中填写远程 Linux BotScreen 网关地址',
    }
  }

  const verRes = runWslSync(['--version'], { timeoutMs: 10_000 })
  const verCombined = `${verRes.stdout}\n${verRes.stderr}`.trim()
  if (!verRes.ok && verRes.errnoCode === 'ENOENT') {
    return {
      ...base,
      status: 'needs_wsl_install',
      reason: '当前 Windows 尚未安装 WSL2（未找到 wsl.exe）',
      fixHint: '点击「一键启用 WSL2」自动安装，或以管理员执行：wsl --install --no-distribution',
      diagnosticDetail: verCombined.slice(0, 240),
    }
  }
  if (WSL_VIRT_DISABLED_RE.test(verCombined)) {
    return {
      ...base,
      status: 'virtualization_disabled',
      reason: 'Windows 硬件虚拟化（VT-x / AMD-V）或「虚拟机平台」功能未开启',
      fixHint: '请在 BIOS 中启用 Intel VT-x / AMD-V，并点击「一键启用 WSL2」或以管理员运行：wsl --install --no-distribution',
      diagnosticDetail: verCombined.slice(0, 240),
    }
  }
  if (!verRes.ok && WSL_NOT_INSTALLED_RE.test(verCombined)) {
    return {
      ...base,
      status: 'needs_wsl_install',
      reason: '当前系统尚未启用 WSL2 子系统（点击「一键启用 WSL2」即可自动安装）',
      fixHint: '点击「一键启用 WSL2」自动启用，或以管理员执行：wsl --install --no-distribution',
      diagnosticDetail: verCombined.slice(0, 240),
    }
  }

  let versionInfo = verRes.ok ? parseWslVersionInfo(verRes.stdout) : { wslVersion: '', kernelVersion: '' }
  let statusDefaultV2 = false
  let statusCombined = ''
  // Windows 10 inbox `wsl.exe` does not support `--version` (prints "Invalid command line option"),
  // so fall back to `wsl --status` before classifying as outdated.
  if (!verRes.ok) {
    const statusRes = runWslSync(['--status'], { timeoutMs: 8000 })
    statusCombined = `${statusRes.stdout}\n${statusRes.stderr}`.trim()
    if (WSL_VIRT_DISABLED_RE.test(statusCombined)) {
      return {
        ...base,
        status: 'virtualization_disabled',
        reason: 'Windows 硬件虚拟化（VT-x / AMD-V）或「虚拟机平台」功能未开启',
        fixHint: '请在 BIOS 开启虚拟化并执行：wsl --install --no-distribution',
        diagnosticDetail: statusCombined.slice(0, 240),
      }
    }
    if (WSL_NOT_INSTALLED_RE.test(statusCombined)) {
      return {
        ...base,
        status: 'needs_wsl_install',
        reason: '当前系统尚未启用 WSL2 子系统（点击「一键启用 WSL2」即可自动安装）',
        fixHint: '点击「一键启用 WSL2」自动启用，或以管理员执行：wsl --install --no-distribution',
        diagnosticDetail: statusCombined.slice(0, 240),
      }
    }
    if (WSL_KERNEL_UPDATE_RE.test(statusCombined)) {
      return {
        ...base,
        status: 'needs_wsl_update',
        reason: '当前 Windows 缺少 WSL2 内核组件（点击「一键启用 WSL2」自动更新）',
        fixHint: '点击「一键启用 WSL2」自动更新，或以管理员执行：wsl --update',
        diagnosticDetail: statusCombined.slice(0, 240),
      }
    }
    if (statusRes.ok) {
      const parsedStatus = parseWslVersionInfo(statusRes.stdout)
      if (!versionInfo.kernelVersion && parsedStatus.kernelVersion) {
        versionInfo = { ...versionInfo, kernelVersion: parsedStatus.kernelVersion }
      }
      if (/(?:Default\s*Version|默认版本|預設版本)\s*[:：]\s*2\b/iu.test(statusRes.stdout) || Boolean(parsedStatus.kernelVersion)) {
        statusDefaultV2 = true
      }
    }
  }

  const listRes = runWslSync(['--list', '--verbose'], { timeoutMs: 10_000 })
  const listCombined = `${listRes.stdout}\n${listRes.stderr}`.trim()
  const detailSample = (listCombined || statusCombined || verCombined).replace(/\s+/g, ' ').slice(0, 220)

  if (!listRes.ok) {
    // Check "no installed distributions" FIRST! On Windows 11 with WSL 2/3 already installed
    // and 0 distros, `wsl --list --verbose` exits non-zero and prints help text mentioning
    // `'wsl.exe --install <Distro>'`, which must NEVER be misclassified as WSL not installed.
    const noDistroYet = WSL_NO_DISTRO_RE.test(listCombined)
    if (!noDistroYet) {
      if (WSL_VIRT_DISABLED_RE.test(listCombined)) {
        return {
          ...base,
          ...versionInfo,
          status: 'virtualization_disabled',
          reason: 'Windows 硬件虚拟化或「虚拟机平台」未启用（若在 Parallels/VMware 虚拟机内，请在虚拟机设置开启「嵌套虚拟化」）',
          fixHint: '物理机请在 BIOS 开启 VT-x/AMD-V；Parallels/VMware 请在虚拟机 CPU 高级设置勾选「启用嵌套虚拟化」',
          diagnosticDetail: detailSample,
        }
      }
      if (!verRes.ok && WSL_NOT_INSTALLED_RE.test(listCombined)) {
        return {
          ...base,
          ...versionInfo,
          status: 'needs_wsl_install',
          reason: '当前系统尚未启用 WSL2 子系统（点击「一键启用 WSL2」即可自动安装）',
          fixHint: '点击「一键启用 WSL2」自动启用，或以管理员执行：wsl --install --no-distribution',
          diagnosticDetail: detailSample,
        }
      }
      if (WSL_KERNEL_UPDATE_RE.test(listCombined)) {
        return {
          ...base,
          ...versionInfo,
          status: 'needs_wsl_update',
          reason: '当前 Windows 需要更新 WSL2 内核组件（点击「一键启用 WSL2」即可自动更新）',
          fixHint: '点击「一键启用 WSL2」自动更新，或以管理员执行：wsl --update',
          diagnosticDetail: detailSample,
        }
      }
      if (!verRes.ok && !statusDefaultV2) {
        const timedOut = listRes.errnoCode === 'ETIMEDOUT' || verRes.errnoCode === 'ETIMEDOUT'
        return {
          ...base,
          ...versionInfo,
          status: 'needs_wsl_update',
          reason: timedOut
            ? 'WSL2 服务响应超时，请点击「一键启用 WSL2」自动修复或稍后重试'
            : `当前 WSL 版本较旧或未完成初始化，请点击「一键启用 WSL2」自动更新${detailSample ? `（${detailSample.slice(0, 80)}）` : ''}`,
          fixHint: '点击「一键启用 WSL2」自动更新，或以管理员执行：wsl --update',
          diagnosticDetail: detailSample,
        }
      }
    }
  }

  const distros = parseWslListVerbose(listRes.stdout)
  const found = distros.find(d => d.name.toLowerCase() === String(distro).toLowerCase())
  if (found && found.version === 1) {
    // WSL1 fallback is fully supported (e.g. Parallels on Apple Silicon Mac or Windows PCs without BIOS VT-x):
    // Xvfb + Openbox + BotScreen gateway run natively in userspace with Xlib ZPixmap capture.
    return {
      ...base,
      ...versionInfo,
      supported: true,
      status: 'ready',
      distroImported: true,
      distroState: found.state,
      wslRuntimeVersion: 1,
      reason: '',
      fixHint: '',
      diagnosticDetail: '',
    }
  }

  if (!verRes.ok && !versionInfo.wslVersion && !statusDefaultV2 && distros.length === 0) {
    return {
      ...base,
      status: 'needs_wsl_update',
      reason: '检测到旧版 inbox WSL，请点击「一键启用 WSL2」自动更新至 WSL2',
      fixHint: '点击「一键启用 WSL2」自动更新，或以管理员执行：wsl --update',
      diagnosticDetail: detailSample,
    }
  }

  if (found) {
    return {
      ...base,
      ...versionInfo,
      supported: true,
      status: 'ready',
      distroImported: true,
      distroState: found.state,
      wslRuntimeVersion: found.version || 2,
      reason: '',
      fixHint: '',
      diagnosticDetail: '',
    }
  }

  return {
    ...base,
    ...versionInfo,
    supported: true,
    status: 'needs_import',
    distroImported: false,
    distroState: 'NotImported',
    wslRuntimeVersion: 2,
    reason: '',
    fixHint: '',
    diagnosticDetail: '',
  }
}

/**
 * Read Windows user system proxy (`HKCU\...\Internet Settings`) without popping a console window.
 */
export function readWindowsSystemProxy({
  platform = os.platform(),
  runRegSync = null,
} = {}) {
  if (platform !== 'win32' && !runRegSync) return { enabled: false, server: '' }
  try {
    const stdout = runRegSync
      ? runRegSync()
      : execFileSync(
        'reg.exe',
        ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings', '/v', 'ProxyEnable'],
        { encoding: 'utf8', timeout: 2500, windowsHide: true },
      )
    const enabled = /ProxyEnable\s+REG_DWORD\s+0x1\b/i.test(String(stdout || ''))
    if (!enabled) return { enabled: false, server: '' }
    const srvOut = runRegSync
      ? String(stdout || '')
      : execFileSync(
        'reg.exe',
        ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings', '/v', 'ProxyServer'],
        { encoding: 'utf8', timeout: 2500, windowsHide: true },
      )
    const match = /ProxyServer\s+REG_SZ\s+([^\r\n]+)/i.exec(String(srvOut || ''))
    return { enabled: true, server: match ? match[1].trim() : '' }
  } catch {
    return { enabled: false, server: '' }
  }
}

function readJsonSafe(filePath) {
  try {
    if (!existsSync(filePath)) return null
    return JSON.parse(readFileSync(filePath, 'utf8'))
  } catch {
    return null
  }
}

function writeJsonSafe(filePath, data) {
  try {
    mkdirSync(dirname(filePath), { recursive: true })
    writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, 'utf8')
  } catch { /* ignore */ }
}

async function isTcpOpen(host, port, timeoutMs = 400) {
  return new Promise((resolveOpen) => {
    const sock = net.createConnection({ host, port })
    let settled = false
    const done = (val) => {
      if (settled) return
      settled = true
      try { sock.destroy() } catch { /* ignore */ }
      resolveOpen(val)
    }
    sock.setTimeout(timeoutMs, () => done(false))
    sock.once('connect', () => done(true))
    sock.once('error', () => done(false))
  })
}

/**
 * Parse Windows Internet Settings `ProxyServer` value (either `host:port`, `http://host:port`,
 * or protocol map `http=127.0.0.1:7890;https=127.0.0.1:7890`) into normalized URLs.
 */
export function parseWindowsProxyServer(rawServer) {
  const raw = String(rawServer || '').trim()
  if (!raw) return ''
  let candidate = raw
  if (raw.includes('=')) {
    const map = {}
    for (const part of raw.split(';')) {
      const idx = part.indexOf('=')
      if (idx <= 0) continue
      const k = part.slice(0, idx).trim().toLowerCase()
      const v = part.slice(idx + 1).trim()
      if (k && v) map[k] = v
    }
    candidate = map.https || map.http || map.socks || ''
  }
  if (!candidate) return ''
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) return candidate
  return `http://${candidate}`
}

/**
 * Resolve active Windows host proxy URL (env vars first, then Windows Registry Internet Settings).
 */
export function resolveWindowsHostProxyUrl({ env = process.env, platform = os.platform(), runRegSync = null } = {}) {
  const envProxy = String(env.HTTPS_PROXY || env.https_proxy || env.HTTP_PROXY || env.http_proxy || env.ALL_PROXY || env.all_proxy || '').trim()
  if (envProxy) return envProxy
  const sys = readWindowsSystemProxy({ platform, runRegSync })
  if (!sys.enabled || !sys.server) return ''
  return parseWindowsProxyServer(sys.server)
}

/**
 * Rewrite loopback proxy URLs (`127.0.0.1` / `localhost`) to the Windows host gateway IP
 * reachable from inside WSL2 NAT mode.
 */
export function rewriteProxyForWsl(proxyUrl, wslHostGatewayIp) {
  const raw = String(proxyUrl || '').trim()
  if (!raw) return ''
  const gwIp = String(wslHostGatewayIp || '').trim()
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(gwIp)) return raw
  try {
    const parsed = new URL(raw)
    if (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]') {
      parsed.hostname = gwIp
      return parsed.toString().replace(/\/$/, '')
    }
    return raw
  } catch {
    return raw
  }
}

/**
 * Lightweight localhost TCP bridge used automatically if WSL2 `localhostForwarding`
 * is disabled or unavailable on the target port (`127.0.0.1:<localPort>` -> `<wslIp>:<remotePort>`).
 */
export async function startWslTcpBridge({ listenHost = '127.0.0.1', listenPort = 6200, targetHost, targetPort }) {
  const sockets = new Set()
  const server = net.createServer((client) => {
    client.setNoDelay(true)
    const upstream = net.createConnection({ host: targetHost, port: targetPort })
    upstream.setNoDelay(true)
    sockets.add(client)
    sockets.add(upstream)
    const cleanup = () => {
      sockets.delete(client)
      sockets.delete(upstream)
      try { client.destroy() } catch { /* ignore */ }
      try { upstream.destroy() } catch { /* ignore */ }
    }
    client.pipe(upstream)
    upstream.pipe(client)
    client.on('error', cleanup)
    upstream.on('error', cleanup)
    client.on('close', cleanup)
    upstream.on('close', cleanup)
  })

  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(listenPort, listenHost, () => {
      server.removeListener('error', rejectListen)
      resolveListen()
    })
  })
  const addr = server.address()
  return {
    host: listenHost,
    port: typeof addr === 'object' && addr ? addr.port : listenPort,
    targetHost,
    targetPort,
    close() {
      return new Promise((resolveClose) => {
        for (const s of sockets) {
          try { s.destroy() } catch { /* ignore */ }
        }
        sockets.clear()
        try {
          server.close(() => resolveClose())
        } catch {
          resolveClose()
        }
      })
    },
  }
}

export class WinVmManager {
  #pluginRoot
  #botscreenRoot
  #vmRoot
  #explicitVmRoot
  #dataDir
  #logDir
  #logger
  #platformInfo
  #distro
  #releaseTag
  #mirrorChannels
  #fetchImpl
  #runWslSync
  #runWslAsync
  #spawnImpl
  #proxyReader
  #idleReclaimSec
  #idleStopSec
  #provisioning = null
  #lastMirrorProbe = null
  #provisionPromise = null
  #wslSetupPromise = null
  #runningChild = null
  #bridge = null
  #idleTimer = null
  #idleSinceMs = 0
  #lastActivityMs = 0
  #cacheReclaimed = false
  #activePort = 6200

  constructor({
    pluginRoot = resolve(__dirname, '..'),
    botscreenRoot = '',
    vmRoot = '',
    dataDir = '',
    logDir = '',
    logger = null,
    platformInfo = null,
    distro = process.env.BOTSCREEN_WSL_DISTRO || DEFAULT_WSL_DISTRO,
    releaseTag = process.env.BOTSCREEN_WSL_RELEASE_TAG || DEFAULT_WSL_RELEASE_TAG,
    mirrorChannels = null,
    fetchImpl = fetch,
    runWslSync = defaultRunWslSync,
    runWslAsync = defaultRunWslAsync,
    spawnImpl = spawn,
    proxyReader = resolveWindowsHostProxyUrl,
    idleReclaimSec = Number(process.env.BOTSCREEN_VM_IDLE_RECLAIM_SEC || 15),
    idleStopSec = Number(process.env.BOTSCREEN_VM_IDLE_STOP_SEC || 300),
  } = {}) {
    this.#pluginRoot = resolve(pluginRoot)
    this.#botscreenRoot = botscreenRoot ? resolve(botscreenRoot) : this.#pluginRoot
    const baseHome = join(homedir(), '.dsh', 'botmode')
    this.#explicitVmRoot = Boolean(vmRoot)
    this.#vmRoot = vmRoot ? resolve(vmRoot) : join(baseHome, 'vm')
    this.#dataDir = dataDir ? resolve(dataDir) : join(baseHome, 'screens')
    this.#logDir = logDir ? resolve(logDir) : baseHome
    this.#logger = logger
    this.#distro = String(distro || DEFAULT_WSL_DISTRO).trim() || DEFAULT_WSL_DISTRO
    this.#releaseTag = String(releaseTag || DEFAULT_WSL_RELEASE_TAG).trim() || DEFAULT_WSL_RELEASE_TAG
    this.#mirrorChannels = mirrorChannels
    this.#fetchImpl = fetchImpl
    this.#runWslSync = runWslSync
    this.#runWslAsync = runWslAsync
    this.#spawnImpl = spawnImpl
    this.#proxyReader = typeof proxyReader === 'function' ? proxyReader : resolveWindowsHostProxyUrl
    this.#idleReclaimSec = Number.isFinite(idleReclaimSec) && idleReclaimSec >= 5 ? idleReclaimSec : 15
    this.#idleStopSec = Number.isFinite(idleStopSec) && idleStopSec >= 30 ? idleStopSec : 300
    this.#platformInfo = platformInfo || detectWinVmSupport({ distro: this.#distro, runWslSync })
    // Self-heal for legacy inbox WSL: UTF-16 CLI output can make detection mis-read an
    // already-imported WSL1 distro as needs_wsl_update/needs_wsl_install. Probe the distro
    // directly; if it runs, treat the backend as ready in WSL1 compatibility mode.
    if (os.platform() === 'win32' && (!this.#platformInfo.supported || this.#platformInfo.status === 'needs_wsl_update' || this.#platformInfo.status === 'needs_wsl_install')) {
      try {
        const _probe = runWslSync(['-d', this.#distro, '-u', 'root', '--', 'true'], { timeoutMs: 8000 })
        if (_probe && _probe.ok) {
          this.#platformInfo = { ...this.#platformInfo, isWin: true, supported: true, status: 'ready', distroImported: true, distroState: 'Running', wslRuntimeVersion: 1, reason: '', fixHint: '' }
        }
      } catch { /* keep original detection */ }
    }
  }

  platformInfo({ refresh = false } = {}) {
    if (refresh && this.#platformInfo?.isWin) {
      this.#platformInfo = detectWinVmSupport({
        platform: this.#platformInfo.platform,
        arch: this.#platformInfo.arch,
        release: this.#platformInfo.buildNumber ? `10.0.${this.#platformInfo.buildNumber}` : os.release(),
        distro: this.#distro,
        runWslSync: this.#runWslSync,
      })
    }
    return { ...this.#platformInfo }
  }

  canAutoStart() {
    const st = this.#platformInfo?.status || ''
    return Boolean(this.#platformInfo?.supported || st === 'needs_wsl_update' || st === 'needs_wsl_install')
  }

  canSilentWarmUp() {
    return Boolean(this.#platformInfo?.supported)
  }

  canOneClickSetup() {
    const st = this.#platformInfo?.status || ''
    return Boolean(this.#platformInfo?.isWin && (st === 'needs_wsl_install' || st === 'needs_wsl_update'))
  }

  async probeMirrors({ timeoutMs = 3500 } = {}) {
    const result = await probeMirrors({
      releaseTag: this.#releaseTag,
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

  /**
   * One-click zero-config Windows WSL2 bootstrap (elevated UAC `wsl --install --no-distribution` or `wsl --update`).
   */
  async autoInstallWsl({ runElevated = null } = {}) {
    if (this.#wslSetupPromise) return this.#wslSetupPromise
    this.#wslSetupPromise = this.#autoInstallWslInner({ runElevated }).finally(() => {
      this.#wslSetupPromise = null
    })
    return this.#wslSetupPromise
  }

  async #autoInstallWslInner({ runElevated = null } = {}) {
    const info = this.platformInfo({ refresh: true })
    if (!info.isWin) {
      return { ok: false, status: 'not-win32', rebootRequired: false, message: '仅支持在 Windows 宿主机上自动启用 WSL2' }
    }
    if (info.supported) {
      return { ok: true, status: info.status, rebootRequired: false, message: 'WSL2 已就绪，无需重复安装' }
    }
    const isUpdate = info.status === 'needs_wsl_update'
    const isInstall = info.status === 'needs_wsl_install'
    if (!isUpdate && !isInstall) {
      return {
        ok: false,
        status: info.status,
        rebootRequired: false,
        message: info.reason || '当前 Windows 环境暂无法自动启用 WSL2',
        fixHint: info.fixHint || '',
      }
    }
    const isDistroV1 = isUpdate && Boolean(info.distroImported)
    const wslArgs = isDistroV1
      ? ['--set-version', this.#distro, '2']
      : (isUpdate ? ['--update'] : ['--install', '--no-distribution'])
    this.#setProvisioning({
      phase: 'installing_wsl',
      message: isDistroV1
        ? `正在将 ${this.#distro} 升级至 WSL2…`
        : (isUpdate ? '正在自动更新 Windows WSL2 内核（请确认 UAC 提示）…' : '正在自动启用 Windows WSL2 子系统（请确认 UAC 提示）…'),
      percent: 5,
      error: '',
    })
    try {
      if (typeof runElevated === 'function') {
        await runElevated(wslArgs)
      } else {
        const argList = wslArgs.map(a => `'${a}'`).join(',')
        await execFileAsync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-WindowStyle', 'Hidden',
            '-Command',
            `$p = Start-Process -FilePath 'wsl.exe' -ArgumentList @(${argList}) -Verb RunAs -PassThru -Wait; exit $p.ExitCode`,
          ],
          { timeout: 300_000, windowsHide: true },
        )
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      this.#setProvisioning({ phase: 'error', message: `自动启用 WSL2 失败：${msg}`, error: `自动启用 WSL2 失败：${msg}`, percent: null, speedBps: 0, etaSec: null })
      return { ok: false, status: info.status, rebootRequired: false, message: `自动启用 WSL2 失败（可能取消了管理员授权）：${msg}`, fixHint: info.fixHint || '' }
    }

    const after = this.platformInfo({ refresh: true })
    if (after.supported) {
      this.#setProvisioning({ phase: 'wsl_ready', message: 'WSL2 已就绪，正在继续准备虚拟屏镜像…', percent: 10, error: '' })
      return { ok: true, status: after.status, rebootRequired: false, message: 'WSL2 已自动就绪' }
    }
    if (after.status === 'virtualization_disabled') {
      const virtReason = after.reason || '硬件虚拟化或嵌套虚拟化未开启'
      this.#setProvisioning({ phase: 'error', message: virtReason, error: virtReason, percent: null, speedBps: 0, etaSec: null })
      return { ok: false, status: after.status, rebootRequired: false, message: virtReason, fixHint: after.fixHint || '' }
    }
    this.#setProvisioning({
      phase: 'reboot_required',
      message: 'WSL2 组件已安装完成，请重启一次 Windows，重启后打开虚拟屏将自动拉起，无需再配置。',
      percent: 100,
      error: '',
    })
    return {
      ok: true,
      status: 'reboot_required',
      rebootRequired: true,
      message: 'WSL2 组件已安装完成，请重启一次 Windows 后自动生效',
    }
  }

  distroName() {
    return this.#distro
  }

  distroInstallDir() {
    return join(this.#vmRoot, 'wsl', this.#distro)
  }

  downloadCacheDir() {
    return join(this.#vmRoot, 'downloads')
  }

  syncMetaPath() {
    return join(this.distroInstallDir(), 'sync-meta.json')
  }

  gatewayLogPath(port = 6200) {
    return join(this.#logDir, `botscreen-wsl-${port}.log`)
  }

  isBalloonShrunk() {
    return false
  }

  async ensureActiveMemory() {
    return { restored: false, balloonShrunk: false }
  }

  touchActivity(port = 6200) {
    this.#activePort = port || 6200
    this.#lastActivityMs = Date.now()
    this.#idleSinceMs = 0
    this.#cacheReclaimed = false
  }

  isRunning(port = 6200) {
    if (this.#runningChild && this.#runningChild.exitCode === null && !this.#runningChild.killed) {
      return true
    }
    if (this.#bridge && this.#bridge.port === (port || 6200)) {
      return true
    }
    if (!this.#platformInfo?.isWin) return false
    const listRes = this.#runWslSync(['--list', '--verbose'], { timeoutMs: 3000 })
    if (!listRes.ok) return false
    const found = parseWslListVerbose(listRes.stdout).find(
      d => d.name.toLowerCase() === this.#distro.toLowerCase(),
    )
    return Boolean(found && /^running$/i.test(found.state))
  }

  isMountStale() {
    const meta = readJsonSafe(this.syncMetaPath())
    if (!meta || !meta.fingerprint) return false
    const current = computeBotscreenFingerprint(join(this.#botscreenRoot, 'botscreen'))
    return Boolean(current.fingerprint && current.fingerprint !== meta.fingerprint)
  }

  diagnostics(port = 6200) {
    const running = this.isRunning(port)
    const syncMeta = readJsonSafe(this.syncMetaPath())
    return {
      backend: 'win-wsl2-microvm',
      supported: Boolean(this.#platformInfo?.supported),
      status: this.#platformInfo?.status || 'unknown',
      platform: this.#platformInfo?.platform || os.platform(),
      arch: this.#platformInfo?.arch || os.arch(),
      vmArch: this.#platformInfo?.vmArch || 'amd64',
      buildNumber: this.#platformInfo?.buildNumber || 0,
      distro: this.#distro,
      distroImported: Boolean(this.#platformInfo?.distroImported),
      wslVersion: this.#platformInfo?.wslVersion || '',
      kernelVersion: this.#platformInfo?.kernelVersion || '',
      installDir: this.distroInstallDir(),
      running,
      cacheReclaimed: this.#cacheReclaimed,
      codeFingerprint: syncMeta?.fingerprint || '',
      bridge: this.#bridge
        ? { active: true, listenPort: this.#bridge.port, targetHost: this.#bridge.targetHost, targetPort: this.#bridge.targetPort }
        : { active: false },
      provisioning: this.#provisioning ? { ...this.#provisioning } : null,
      mirrors: this.#lastMirrorProbe?.mirrors || this.#provisioning?.mirrors || [],
      canOneClickSetup: this.canOneClickSetup(),
      reason: this.#platformInfo?.reason || '',
      fixHint: this.#platformInfo?.fixHint || '',
    }
  }

  #setProvisioning(patch) {
    this.#provisioning = patch ? { ...(this.#provisioning || {}), ...patch, updatedAt: Date.now() } : null
  }

  #findCachedTarball(filename) {
    const candidates = [join(this.downloadCacheDir(), filename)]
    if (!this.#explicitVmRoot) {
      const std = join(homedir(), '.dsh', 'botmode', 'vm', 'downloads', filename)
      if (!candidates.includes(std)) candidates.push(std)
    }
    for (const p of candidates) {
      try {
        if (existsSync(p) && statSync(p).size > 1024 * 1024) return p
      } catch { /* ignore */ }
    }
    return ''
  }

  async #tryLocalDockerBuildWslTarball(vmArch, destPath, emit) {
    const vmImageDir = join(this.#pluginRoot, 'vm-image')
    if (!existsSync(join(vmImageDir, 'Dockerfile'))) return false
    try {
      await execFileAsync('docker', ['info'], { timeout: 6000, windowsHide: true })
    } catch {
      return false
    }
    emit({
      phase: 'building_local',
      artifact: `botscreen-wsl-linux-${vmArch}.tar.gz`,
      message: `远端 Release 资产暂不可用，检测到本机 Docker，正在自动构建 WSL2 根文件系统 (${vmArch})…`,
      percent: 10,
      error: '',
    })
    const imageTag = `dsh-botscreen-wsl:${vmArch}`
    const platform = vmArch === 'arm64' ? 'linux/arm64' : 'linux/amd64'
    await execFileAsync(
      'docker',
      ['build', '--platform', platform, '--build-arg', 'TARGET_MODE=wsl', '-t', imageTag, vmImageDir],
      { timeout: 900_000, windowsHide: true },
    )
    const { stdout } = await execFileAsync(
      'docker',
      ['create', '--platform', platform, imageTag, '/usr/local/bin/dsh-wsl-init'],
      { timeout: 30_000, windowsHide: true },
    )
    const cid = String(stdout || '').trim()
    if (!cid) return false
    try {
      mkdirSync(dirname(destPath), { recursive: true })
      await new Promise((resolveExport, rejectExport) => {
        const exp = spawn('docker', ['export', cid], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
        const gz = createGzip({ level: 6 })
        const out = createWriteStream(destPath)
        let stderrText = ''
        exp.stderr.on('data', d => { stderrText += String(d) })
        exp.on('error', rejectExport)
        gz.on('error', rejectExport)
        out.on('error', rejectExport)
        out.on('finish', () => resolveExport())
        exp.on('close', (code) => {
          if (code !== 0) rejectExport(new Error(`docker export exited ${code}: ${stderrText.trim()}`))
        })
        exp.stdout.pipe(gz).pipe(out)
      })
      return existsSync(destPath) && statSync(destPath).size > 0
    } finally {
      await execFileAsync('docker', ['rm', '-f', cid], { timeout: 15_000, windowsHide: true }).catch(() => undefined)
    }
  }

  /**
   * Ensure the private WSL2 distro `dsh-botscreen` is downloaded and imported.
   * Safe for concurrent callers (single-flight deduplication).
   */
  async provision({ onProgress = null } = {}) {
    if (!this.#platformInfo?.supported) {
      throw new Error(this.#platformInfo?.reason || '当前 Windows 环境不支持 WSL2 虚拟屏')
    }
    if (this.#platformInfo.status === 'ready' && this.#platformInfo.distroImported) {
      return { imported: false, distro: this.#distro }
    }
    if (this.#provisionPromise) return this.#provisionPromise

    this.#provisionPromise = (async () => {
      const vmArch = this.#platformInfo.vmArch || 'amd64'
      const artifactKey = `wsl_${vmArch}`
      const channels = buildMirrorChannels({
        releaseTag: this.#releaseTag,
        channels: this.#mirrorChannels,
      })

      this.#setProvisioning({ phase: 'probing', message: '正在测速选择最快的国内/海外镜像源…', percent: 0, mirrors: [] })
      const ranked = await rankMirrorChannels(channels, {
        probeFile: 'manifest.json',
        fetchImpl: this.#fetchImpl,
      })
      const mirrorSummary = summarizeMirrorProbe(ranked)
      this.#lastMirrorProbe = {
        releaseTag: this.#releaseTag,
        testedAt: new Date().toISOString(),
        fastest: mirrorSummary.find(m => m.reachable) || null,
        mirrors: mirrorSummary,
      }
      this.#setProvisioning({
        phase: 'probing',
        message: this.#lastMirrorProbe.fastest
          ? `测速完成，已优选 ${this.#lastMirrorProbe.fastest.name} (${this.#lastMirrorProbe.fastest.latencyMs}ms)`
          : '镜像测速完成，开始拉取镜像清单…',
        mirrors: mirrorSummary,
      })
      const { manifest } = await fetchVmManifest({
        channels: ranked,
        fetchImpl: this.#fetchImpl,
        logger: this.#logger,
        defaultArtifacts: DEFAULT_WSL_ARTIFACTS,
        defaultReleaseTag: this.#releaseTag,
        logPrefix: 'win-vm',
      })

      const spec = manifest?.artifacts?.[artifactKey] || DEFAULT_WSL_ARTIFACTS[artifactKey]
      if (!spec || !spec.filename) {
        throw new Error(`镜像清单缺少 Windows WSL2 架构 ${vmArch} 的制品定义`)
      }

      let tarDest = this.#findCachedTarball(spec.filename) || join(this.downloadCacheDir(), spec.filename)
      mkdirSync(this.downloadCacheDir(), { recursive: true })
      mkdirSync(this.distroInstallDir(), { recursive: true })

      const emit = (ev) => {
        this.#setProvisioning(ev)
        if (typeof onProgress === 'function') onProgress(ev)
      }

      if (!existsSync(tarDest) || statSync(tarDest).size <= 1024 * 1024) {
        try {
          await downloadArtifactWithMirrors({
            channels: ranked,
            filename: spec.filename,
            destPath: tarDest,
            expectedSha256: spec.sha256 || '',
            expectedSize: Number(spec.size || 0),
            fetchImpl: this.#fetchImpl,
            onProgress: emit,
            logger: this.#logger,
            logPrefix: 'win-vm',
          })
        } catch (dlErr) {
          const canLocalBuild = dlErr?.code === 'RELEASE_ASSETS_MISSING'
          const built = canLocalBuild
            ? await this.#tryLocalDockerBuildWslTarball(vmArch, tarDest, emit).catch(() => false)
            : false
          if (!built) throw dlErr
        }
      }

      emit({ phase: 'importing', artifact: spec.filename, message: `正在导入独立 WSL2 实例 (${this.#distro})…`, percent: 100 })
      let importedWslVersion = 2
      let importRes = await this.#runWslAsync(
        ['--import', this.#distro, this.distroInstallDir(), tarDest, '--version', '2'],
        { timeoutMs: 300_000 },
      )
      if (!importRes.ok) {
        const rawErr = `${importRes.stderr || ''}\n${importRes.stdout || ''}`.trim()
        if (WSL_VIRT_DISABLED_RE.test(rawErr) || /HCS_E_HYPERV_NOT_INSTALLED|0x80370102|0x80370114/iu.test(rawErr)) {
          // Automatic WSL1 fallback when nested virtualization / Hyper-V EL2 is unavailable
          // (e.g. Parallels Desktop on Apple Silicon Mac or Windows PCs with BIOS VT-x disabled).
          this.#logger?.warn?.(`win-vm: WSL2 import unavailable (${rawErr.slice(0, 120)}); falling back to WSL1 compat mode`)
          emit({ phase: 'importing', artifact: spec.filename, message: `当前环境未开启硬件虚拟化，正在自动切换为 WSL1 兼容模式导入 (${this.#distro})…`, percent: 100 })
          await this.#runWslAsync(['--unregister', this.#distro], { timeoutMs: 15_000 }).catch(() => undefined)
          mkdirSync(this.distroInstallDir(), { recursive: true })
          importRes = await this.#runWslAsync(
            ['--import', this.#distro, this.distroInstallDir(), tarDest, '--version', '1'],
            { timeoutMs: 300_000 },
          )
          if (importRes.ok) {
            importedWslVersion = 1
          } else {
            const wsl1Err = `${importRes.stderr || ''}\n${importRes.stdout || ''}`.trim()
            const virtMsg = `WSL2 未开启硬件虚拟化且 WSL1 兼容导入失败：${wsl1Err || rawErr}`
            this.#platformInfo = {
              ...this.#platformInfo,
              supported: false,
              status: 'virtualization_disabled',
              reason: virtMsg,
              fixHint: '请在 Windows 启用「适用于 Linux 的 Windows 子系统」功能，或在 BIOS 开启虚拟化',
            }
            throw new Error(virtMsg)
          }
        } else {
          throw new Error(`wsl --import ${this.#distro} 失败: ${rawErr || `exit ${importRes.code}`}`)
        }
      }

      if (process.env.BOTSCREEN_KEEP_WSL_TARBALL !== '1') {
        try { rmSync(tarDest, { force: true }) } catch { /* ignore */ }
      }

      this.#platformInfo = {
        ...this.#platformInfo,
        status: 'ready',
        distroImported: true,
        distroState: 'Stopped',
        wslRuntimeVersion: importedWslVersion,
      }
      this.#setProvisioning({
        phase: 'ready',
        message: importedWslVersion === 1 ? 'Windows 虚拟屏底座已就绪（WSL1 兼容模式）' : 'Windows 虚拟屏底座已就绪',
        percent: 100,
      })
      this.#logger?.info?.(`win-vm: imported private WSL${importedWslVersion} distro '${this.#distro}' (${vmArch})`)
      return { imported: true, distro: this.#distro, wslVersion: importedWslVersion, installDir: this.distroInstallDir() }
    })().catch((err) => {
      const errMsg = err instanceof Error ? err.message : String(err)
      this.#setProvisioning({
        phase: 'error',
        message: errMsg,
        error: errMsg,
        percent: null,
        speedBps: 0,
        etaSec: null,
      })
      throw err
    }).finally(() => {
      this.#provisionPromise = null
    })

    return this.#provisionPromise
  }

  /**
   * Sync the plugin's live `botscreen/` & `web/` files into `/opt/dsh-botscreen` inside WSL2 ext4
   * whenever the tree fingerprint changes (takes ~100-150ms, zero image re-download).
   */
  async syncBotscreenCode({ force = false } = {}) {
    const bsDir = join(this.#botscreenRoot, 'botscreen')
    if (!existsSync(bsDir)) {
      return { synced: false, skipped: true, reason: 'missing-botscreen-dir' }
    }
    const { fingerprint, fileCount } = computeBotscreenFingerprint(bsDir)
    const prevMeta = readJsonSafe(this.syncMetaPath())
    if (!force && prevMeta && prevMeta.fingerprint === fingerprint && fingerprint) {
      return { synced: false, skipped: true, fingerprint, fileCount }
    }

    const entries = collectDirectoryTarEntries(this.#botscreenRoot, ['botscreen', 'web'])
    const wslInitLocal = join(this.#pluginRoot, 'vm-image', 'wsl-init.sh')
    if (existsSync(wslInitLocal)) {
      entries.push({
        path: 'wsl-init.sh',
        content: readFileSync(wslInitLocal),
        mode: 0o755,
      })
    }
    const tarBuf = createPosixTarBuffer(entries)
    const res = await this.#runWslAsync(
      [
        '-d', this.#distro,
        '-u', 'root',
        '--',
        'sh', '-lc',
        'mkdir -p /opt/dsh-botscreen && tar -xf - -C /opt/dsh-botscreen && if [ -f /opt/dsh-botscreen/wsl-init.sh ]; then cp /opt/dsh-botscreen/wsl-init.sh /usr/local/bin/dsh-wsl-init && chmod +x /usr/local/bin/dsh-wsl-init; fi',
      ],
      { timeoutMs: 30_000, input: tarBuf },
    )
    if (!res.ok) {
      throw new Error(`同步 botscreen 代码至 WSL2 失败: ${res.stderr || res.stdout || `exit ${res.code}`}`)
    }
    writeJsonSafe(this.syncMetaPath(), {
      fingerprint,
      fileCount,
      syncedAt: new Date().toISOString(),
      sourceRoot: this.#botscreenRoot,
    })
    this.#logger?.info?.(`win-vm: synced ${entries.length} botscreen files into WSL2 (fp=${fingerprint.slice(0, 10)})`)
    return { synced: true, fingerprint, fileCount: entries.length }
  }

  async #detectWslIp() {
    const res = await this.#runWslAsync(['-d', this.#distro, '-u', 'root', '--', 'hostname', '-I'], { timeoutMs: 4000 })
    if (!res.ok) return ''
    const ips = res.stdout.trim().split(/\s+/).filter(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip) && !ip.startsWith('127.'))
    return ips[0] || ''
  }

  async #detectWslHostGatewayIp() {
    const res = await this.#runWslAsync(
      ['-d', this.#distro, '-u', 'root', '--', 'sh', '-lc', "ip route show default 2>/dev/null | awk '/default/ {print $3; exit}'"],
      { timeoutMs: 4000 },
    ).catch(() => ({ ok: false, stdout: '' }))
    const ip = String(res?.stdout || '').trim().split(/\s+/)[0] || ''
    return /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? ip : ''
  }

  async ensureRunning({
    host = '127.0.0.1',
    port = 6200,
    healthProbe = null,
    bootTimeoutMs = 45_000,
    runElevated = null,
  } = {}) {
    if (this.#platformInfo?.status === 'needs_wsl_update' || this.#platformInfo?.status === 'needs_wsl_install') {
      const setupRes = await this.autoInstallWsl({ runElevated })
      if (!setupRes.ok) {
        throw new Error(setupRes.message || this.#platformInfo?.reason || 'WSL2 自动启用/更新失败')
      }
      if (setupRes.rebootRequired) {
        throw new Error(setupRes.message || 'WSL2 组件已启用完成，请重启一次 Windows 后生效')
      }
    }
    if (!this.#platformInfo?.supported) {
      throw new Error(this.#platformInfo?.reason || '当前 Windows 环境不支持 WSL2 虚拟屏')
    }
    const gwPort = Number(port) || 6200
    this.#activePort = gwPort

    if (typeof healthProbe === 'function') {
      const quick = await healthProbe().catch(() => ({ available: false }))
      if (quick?.available && !this.isMountStale()) {
        this.touchActivity(gwPort)
        this.#startIdleWatcher(gwPort)
        return { running: true, spawned: false, port: gwPort }
      }
    }

    // 1. Provision private WSL2 distro if first-time run
    if (this.#platformInfo.status === 'needs_import' || !this.#platformInfo.distroImported) {
      await this.provision()
    }

    // 2. Sync latest plugin botscreen/ code into WSL2 ext4
    await this.syncBotscreenCode({ force: this.isMountStale() })

    // 3. Ensure host asset dir exists on Windows & build env for wsl-init
    mkdirSync(this.#dataDir, { recursive: true })
    mkdirSync(this.#logDir, { recursive: true })
    const hostAssetsWslPath = winPathToWsl(this.#dataDir)

    const totalHostMb = Math.floor(os.totalmem() / (1024 * 1024))
    const defaultMinFreeMb = totalHostMb > 0 && totalHostMb <= 6144 ? 256 : 512
    const minFreeMb = String(process.env.BOTSCREEN_MIN_FREE_MB || defaultMinFreeMb).trim()
    const envPairs = [
      `BOTSCREEN_PORT=${gwPort}`,
      'BOTSCREEN_HOST=0.0.0.0',
      'BOTSCREEN_DATA_ROOT=/var/lib/dsh-botscreen',
      `BOTSCREEN_HOST_ASSETS_ROOT=${hostAssetsWslPath}`,
      `BOTSCREEN_MIN_FREE_MB=${minFreeMb}`,
      'BOTSCREEN_AUTO_INSTALL_DEPS=0',
    ]
    if (this.#platformInfo?.wslRuntimeVersion === 1) {
      envPairs.push('BOTSCREEN_CAPTURE=xlib', 'BOTSCREEN_WSL_VERSION=1')
    }
    const adminTok = String(process.env.BOTSCREEN_ADMIN_TOKEN || '').trim()
    if (adminTok) envPairs.push(`BOTSCREEN_ADMIN_TOKEN=${adminTok}`)

    // Auto-forward Windows host proxy into WSL2 (rewriting loopback 127.0.0.1/localhost -> WSL2 host gateway IP)
    const rawHostProxy = String(this.#proxyReader() || '').trim()
    if (rawHostProxy) {
      let effectiveProxy = rawHostProxy
      if (/\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/i.test(rawHostProxy)) {
        const hostGwIp = await this.#detectWslHostGatewayIp()
        if (hostGwIp) {
          effectiveProxy = rewriteProxyForWsl(rawHostProxy, hostGwIp)
        }
      }
      envPairs.push(
        `HTTP_PROXY=${effectiveProxy}`,
        `HTTPS_PROXY=${effectiveProxy}`,
        `http_proxy=${effectiveProxy}`,
        `https_proxy=${effectiveProxy}`,
        'NO_PROXY=127.0.0.1,localhost,::1',
        'no_proxy=127.0.0.1,localhost,::1',
      )
    }

    this.#setProvisioning({ phase: 'booting', message: '正在启动 Windows 虚拟屏服务…', percent: 100, error: '' })

    // Stop any previous stale python gateway inside our private distro before spawning cleanly
    await this.#runWslAsync(
      ['-d', this.#distro, '-u', 'root', '--', 'sh', '-lc', 'pkill -f "botscreen\\.gateway" 2>/dev/null || true'],
      { timeoutMs: 5000 },
    ).catch(() => undefined)

    const logPath = this.gatewayLogPath(gwPort)
    let logFd = null
    try {
      logFd = openSync(logPath, 'a')
    } catch {
      logFd = null
    }

    this.#logger?.info?.(`win-vm: starting BotScreen gateway inside WSL2 distro '${this.#distro}' -> ${host}:${gwPort}`)
    let child
    try {
      child = this.#spawnImpl(
        'wsl.exe',
        ['-d', this.#distro, '-u', 'root', '--', 'env', ...envPairs, '/usr/local/bin/dsh-wsl-init'],
        {
          // CRITICAL on Windows 11: NEVER pass `detached: true` to `wsl.exe`!
          // In Node/libuv, `detached: true` omits `CREATE_NO_WINDOW` (uses `DETACHED_PROCESS`),
          // causing `wsl.exe` to allocate a console and pop open a visible Windows Terminal window.
          // Keeping `detached: false` + `windowsHide: true` sets `CREATE_NO_WINDOW` (0x08000000),
          // making `wsl.exe` run 100% silently in the background with zero terminal window.
          detached: false,
          windowsHide: true,
          env: { ...process.env, WSL_UTF8: '1' },
          stdio: logFd !== null ? ['ignore', logFd, logFd] : 'ignore',
        },
      )
      child.unref?.()
      this.#runningChild = child
    } finally {
      if (logFd !== null) {
        try { closeSync(logFd) } catch { /* ignore */ }
      }
    }

    // 4. Wait for gateway readiness (try localhostForwarding first; auto-enable TCP bridge fallback if needed)
    const deadline = Date.now() + Math.max(10_000, bootTimeoutMs)
    let bridgeAttempted = false
    const startAt = Date.now()

    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`WSL2 BotScreen 网关异常退出 (exit ${child.exitCode})，日志: ${logPath}`)
      }
      if (typeof healthProbe === 'function') {
        const probe = await healthProbe().catch(() => ({ available: false }))
        if (probe?.available) {
          this.#setProvisioning({ phase: 'ready', message: 'Windows 虚拟屏底座已就绪', percent: 100, error: '' })
          this.touchActivity(gwPort)
          this.#startIdleWatcher(gwPort)
          return { running: true, spawned: true, port: gwPort, bridged: Boolean(this.#bridge) }
        }
      } else if (await isTcpOpen(host, gwPort, 400)) {
        this.#setProvisioning({ phase: 'ready', message: 'Windows 虚拟屏底座已就绪', percent: 100, error: '' })
        this.touchActivity(gwPort)
        this.#startIdleWatcher(gwPort)
        return { running: true, spawned: true, port: gwPort, bridged: Boolean(this.#bridge) }
      }

      // If localhostForwarding hasn't exposed `127.0.0.1:<port>` after 3s, check `<wslIp>:<port>` directly
      // and establish a transparent local TCP bridge automatically.
      if (!bridgeAttempted && Date.now() - startAt >= 3000) {
        bridgeAttempted = true
        const wslIp = await this.#detectWslIp()
        if (wslIp && (await isTcpOpen(wslIp, gwPort, 500)) && !(await isTcpOpen(host, gwPort, 300))) {
          try {
            if (this.#bridge) await this.#bridge.close()
            this.#bridge = await startWslTcpBridge({
              listenHost: host,
              listenPort: gwPort,
              targetHost: wslIp,
              targetPort: gwPort,
            })
            this.#logger?.info?.(`win-vm: localhostForwarding unavailable -> enabled TCP bridge ${host}:${gwPort} -> ${wslIp}:${gwPort}`)
          } catch (bridgeErr) {
            this.#logger?.warn?.(`win-vm: TCP bridge fallback failed: ${bridgeErr instanceof Error ? bridgeErr.message : String(bridgeErr)}`)
          }
        }
      }
      await new Promise(r => setTimeout(r, 300))
    }

    throw new Error(`Windows WSL2 BotScreen 网关在 ${Math.round(bootTimeoutMs / 1000)}s 内未就绪（日志: ${logPath}）`)
  }

  #startIdleWatcher(port = 6200) {
    if (this.#idleTimer) return
    this.#idleTimer = setInterval(() => {
      void this.#checkIdleReclaim(port)
    }, 10_000)
    this.#idleTimer.unref?.()
  }

  #stopIdleWatcher() {
    if (this.#idleTimer) {
      clearInterval(this.#idleTimer)
      this.#idleTimer = null
    }
  }

  async #probeActiveScreenCount(port = 6200) {
    try {
      const headers = {}
      const adminTok = String(process.env.BOTSCREEN_ADMIN_TOKEN || '').trim()
      if (adminTok) headers['X-Admin-Token'] = adminTok
      const res = await this.#fetchImpl(`http://127.0.0.1:${port}/api/screens`, {
        headers,
        signal: AbortSignal.timeout(2000),
      })
      if (!res.ok) return null
      const data = await res.json().catch(() => null)
      const list = Array.isArray(data?.screens) ? data.screens : []
      return list.filter(s => s && s.state && s.state !== 'STOPPED').length
    } catch {
      return null
    }
  }

  async #checkIdleReclaim(port = 6200) {
    if (!this.isRunning(port)) {
      this.#stopIdleWatcher()
      return
    }
    const active = await this.#probeActiveScreenCount(port)
    if (active === null || active > 0) {
      this.#idleSinceMs = 0
      this.#cacheReclaimed = false
      return
    }
    const now = Date.now()
    if (!this.#idleSinceMs) this.#idleSinceMs = now
    const effectiveIdleSec = Math.min(
      (now - this.#idleSinceMs) / 1000,
      this.#lastActivityMs ? (now - this.#lastActivityMs) / 1000 : Infinity,
    )

    // Stage 1: drop Linux page caches inside private distro to return memory to Windows quickly
    if (!this.#cacheReclaimed && effectiveIdleSec >= this.#idleReclaimSec) {
      this.#cacheReclaimed = true
      this.#logger?.info?.(`win-vm: all screens idle for ${Math.round(effectiveIdleSec)}s -> reclaiming WSL2 page caches`)
      await this.#runWslAsync(
        ['-d', this.#distro, '-u', 'root', '--', 'sh', '-c', 'sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true'],
        { timeoutMs: 5000 },
      ).catch(() => undefined)
    }

    // Stage 2: terminate private distro completely -> 0 MB RAM / 0% CPU on Windows
    if (effectiveIdleSec >= this.#idleStopSec) {
      this.#logger?.info?.(`win-vm: all screens idle for ${Math.round(effectiveIdleSec)}s (>= ${this.#idleStopSec}s) -> terminating '${this.#distro}' to reclaim 100% RAM/CPU`)
      await this.stopVm({ port })
    }
  }

  async stopVm({ port = this.#activePort || 6200 } = {}) {
    this.#stopIdleWatcher()
    const wasRunning = this.isRunning(port)
    // Graceful gateway shutdown so running sessions can snapshot previews if any
    try {
      const headers = {}
      const adminTok = String(process.env.BOTSCREEN_ADMIN_TOKEN || '').trim()
      if (adminTok) headers['X-Admin-Token'] = adminTok
      await this.#fetchImpl(`http://127.0.0.1:${port}/api/admin/shutdown`, {
        method: 'POST',
        headers,
        signal: AbortSignal.timeout(1500),
      }).catch(() => undefined)
    } catch { /* ignore */ }

    if (this.#bridge) {
      await this.#bridge.close().catch(() => undefined)
      this.#bridge = null
    }
    if (this.#runningChild) {
      try { this.#runningChild.kill('SIGTERM') } catch { /* ignore */ }
      this.#runningChild = null
    }

    // Terminate ONLY our isolated `dsh-botscreen` distro (never `wsl --shutdown` which would kill user distros!)
    await this.#runWslAsync(['--terminate', this.#distro], { timeoutMs: 15_000 }).catch(() => undefined)
    this.#idleSinceMs = 0
    this.#cacheReclaimed = false
    return { stopped: true, wasRunning, distro: this.#distro }
  }
}
