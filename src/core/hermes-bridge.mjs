/**
 * Hermes Agent 本地发现、账号密码（BasicAuth scrypt）认证与零依赖 HTTP/WS 桥接模块。
 *
 * 设计约束：
 *   1. 与 DSH / Antigravity / Codex 共用同一条零知识 E2EE v2/v3 通道（/__dsh/e2e + /__dsh/ws），
 *      所有 /__agent/hermes/* 明文请求在 proxy 层严格拦截（403 e2e_strict_required）；
 *   2. 手机端 Quay 访问 Hermes 依旧强制采用 Hermes 的账号密码验证方式（dashboard.basic_auth）：
 *      - 完整兼容 Hermes 官方 `scrypt$N$r$p$<salt_b64>$<dk_b64>` 密码哈希与环境变量覆盖优先级；
 *      - 恒定时间 scrypt 校验（含虚拟哈希防用户名枚举时序侧信道）+ 滑动窗口防爆破限流（429）；
 *      - 完整兼容直接密码登录（POST /auth/password-login）、RFC 8252 原生 PKCE 授权码流
 *        （/auth/native/authorize -> /auth/password-login -> /auth/native/token & refresh）、
 *        Bearer Token、会话 Cookie、HTTP Basic 头以及单次 WebSocket 票据（ws-ticket / socket-ticket）；
 *      - 即使外层 QuayRemote E2EE 隧道已绑定，未通过 Hermes 账号密码认证的请求一律返回 401 / WS 4401；
 *   3. 本地回环零重启桥接：
 *      - 优先通过 Hermes 本地私有控制套接字（POSIX `gateway.sock` / `gateway.sock.path`、Windows 命名管道）
 *        发现运行中的 `hermes gateway`，按请求签发一次性 `native-http` / `interactive` 本地票据转发，
 *        无需用户手动暴露 9120 端口，也绝不强杀或重启已在运行的 Hermes 守护进程。
 */
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import {
  createHash,
  createHmac,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { FrameParser, OPCODE, acceptKey, encodeFrame } from './ws.mjs'
import { writeJsonAtomic } from './util.mjs'

export const HERMES_AGENT_PREFIX = '/__agent/hermes'
const DEFAULT_HERMES_WEBAPP_PORT = 9120
const DEFAULT_ACCESS_TTL_SEC = 12 * 60 * 60
const REFRESH_TTL_SEC = 30 * 24 * 60 * 60
const WS_TICKET_TTL_SEC = 30
const NATIVE_PENDING_TTL_SEC = 600
const NATIVE_CODE_TTL_SEC = 120
const SCRYPT_N = 16384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_DKLEN = 32
const SCRYPT_SALT_BYTES = 16
const SCRYPT_MAXMEM = 64 * 1024 * 1024
const PW_RATE_MAX_ATTEMPTS = 10
const PW_RATE_WINDOW_MS = 60_000

const FRAME_DATA = 1
const FRAME_CONTROL = 2

const GATEWAY_WS_PROTOCOL = 'hermes-gateway-v1'
const GATEWAY_WS_TICKET_PREFIX = 'hermes-gateway-ticket.'
const PLUGIN_WS_PROTOCOL = 'hermes-plugin-v1'
const PLUGIN_WS_TICKET_PREFIX = 'hermes-plugin-ticket.'

const UNEXPANDED_SHELL_MARKERS = ['$(', '`', 'openssl rand']
const PROFILE_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/

const STRIP_TO_HERMES_HEADERS = new Set([
  'host',
  'origin',
  'referer',
  'cookie',
  'authorization',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'accept-encoding',
  'x-hermes-gateway-ticket',
  'x-hermes-session-token',
  'x-hermes-window-ticket',
  'x-dsh-e2e-sid',
  'x-dsh-lane',
  'forwarded',
  'x-real-ip',
  'cf-connecting-ip',
  'cf-ipcountry',
  'cf-ray',
  'cf-visitor',
  'true-client-ip',
  'via',
])

/** 生成与 Hermes `plugins.dashboard_auth.basic.hash_password` 100% 兼容的 scrypt 哈希串。 */
export function hashHermesPassword(password) {
  const salt = randomBytes(SCRYPT_SALT_BYTES)
  const dk = scryptSync(Buffer.from(String(password), 'utf8'), salt, SCRYPT_DKLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  })
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64')}$${dk.toString('base64')}`
}

export function parseHermesPasswordHash(encoded) {
  if (typeof encoded !== 'string' || !encoded.startsWith('scrypt$')) return null
  const parts = encoded.trim().split('$')
  if (parts.length !== 6) return null
  const [, nStr, rStr, pStr, saltB64, dkB64] = parts
  const N = Number(nStr)
  const r = Number(rStr)
  const p = Number(pStr)
  if (!Number.isInteger(N) || N <= 1 || (N & (N - 1)) !== 0) return null
  if (!Number.isInteger(r) || r <= 0 || !Number.isInteger(p) || p <= 0) return null
  try {
    const salt = Buffer.from(saltB64, 'base64')
    const dk = Buffer.from(dkB64, 'base64')
    if (salt.length === 0 || dk.length === 0) return null
    return { N, r, p, salt, dk }
  } catch {
    return null
  }
}

export function verifyHermesPassword(password, encodedHash) {
  const parsed = parseHermesPasswordHash(encodedHash)
  if (!parsed) return false
  try {
    const actual = scryptSync(
      Buffer.from(String(password), 'utf8'),
      parsed.salt,
      parsed.dk.length,
      { N: parsed.N, r: parsed.r, p: parsed.p, maxmem: SCRYPT_MAXMEM },
    )
    return actual.length === parsed.dk.length && timingSafeEqual(actual, parsed.dk)
  } catch {
    return false
  }
}

const DUMMY_PASSWORD_HASH = hashHermesPassword('dummy-password-for-constant-time-verify')

function constantTimeStringEqual(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8')
  const bufB = Buffer.from(String(b ?? ''), 'utf8')
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, Buffer.alloc(bufA.length))
    return false
  }
  return timingSafeEqual(bufA, bufB)
}

function unquoteScalar(raw) {
  const s = String(raw ?? '').trim()
  if (!s) return ''
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'")
  }
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      return JSON.parse(s)
    } catch {
      return s.slice(1, -1)
    }
  }
  const commentIdx = s.search(/\s+#/)
  return (commentIdx >= 0 ? s.slice(0, commentIdx) : s).trim()
}

export function parseDotEnvText(text) {
  const out = {}
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    let line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    if (line.startsWith('export ')) line = line.slice(7).trim()
    const eq = line.indexOf('=')
    if (eq <= 0) continue
    const key = line.slice(0, eq).trim().replace(/^['"]|['"]$/g, '')
    if (!key) continue
    out[key] = unquoteScalar(line.slice(eq + 1))
  }
  return out
}

/**
 * 零依赖解析 Hermes `config.yaml` 中的嵌套键值（仅提取 `dashboard.basic_auth` 与 `webapp` 标量段）。
 */
export function parseHermesConfigSections(yamlText) {
  const result = { basicAuth: {}, webapp: {}, dashboard: {} }
  const stack = []

  for (const rawLine of String(yamlText || '').split(/\r?\n/)) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue
    const indentMatch = rawLine.match(/^(\s*)/)
    const indent = indentMatch ? indentMatch[1].length : 0
    const trimmed = rawLine.trim()
    if (trimmed.startsWith('- ')) continue
    const colonIdx = trimmed.indexOf(':')
    if (colonIdx <= 0) continue

    const key = trimmed.slice(0, colonIdx).trim().replace(/^['"]|['"]$/g, '')
    const rest = trimmed.slice(colonIdx + 1).trim()

    while (stack.length > 0 && stack[stack.length - 1].indent >= indent) {
      stack.pop()
    }

    if (!rest || rest.startsWith('#')) {
      stack.push({ indent, key })
      continue
    }

    const pathKeys = [...stack.map((x) => x.key), key]
    const value = unquoteScalar(rest)
    if (pathKeys.length === 3 && pathKeys[0] === 'dashboard' && pathKeys[1] === 'basic_auth') {
      result.basicAuth[pathKeys[2]] = value
    } else if (pathKeys.length === 2 && pathKeys[0] === 'webapp') {
      result.webapp[pathKeys[1]] = value
    } else if (pathKeys.length === 2 && pathKeys[0] === 'dashboard') {
      result.dashboard[pathKeys[1]] = value
    }
  }
  return result
}

function expandEnvRefs(val, envLookup) {
  const str = String(val ?? '')
  if (!str.includes('${')) return str
  return str.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, name) => String(envLookup(name) ?? ''))
}

function decodeSigningSecret(rawSecret, fallbackSecretBuf) {
  const raw = String(rawSecret || '').trim()
  if (!raw || UNEXPANDED_SHELL_MARKERS.some((m) => raw.includes(m))) {
    return fallbackSecretBuf
  }
  try {
    if (/^[A-Za-z0-9+/=_-]{22,}$/.test(raw)) {
      const normalized = raw.replace(/-/g, '+').replace(/_/g, '/')
      const decoded = Buffer.from(normalized, 'base64')
      if (decoded.length >= 16) return decoded
    }
  } catch {}
  try {
    if (/^[0-9a-fA-F]{32,}$/.test(raw) && raw.length % 2 === 0) {
      const decoded = Buffer.from(raw, 'hex')
      if (decoded.length >= 16) return decoded
    }
  } catch {}
  const utf8 = Buffer.from(raw, 'utf8')
  return utf8.length >= 16 ? utf8 : createHash('sha256').update(utf8).digest()
}

function signHermesToken(payload, derivedSecret) {
  const raw = Buffer.from(JSON.stringify(payload), 'utf8')
  const sig = createHmac('sha256', derivedSecret).update(raw).digest()
  return Buffer.concat([raw, sig]).toString('base64url')
}

function unsignHermesToken(token, derivedSecret, expectedKind) {
  if (typeof token !== 'string' || token.length < 44) return null
  try {
    const normalized = token.trim().replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
    const blob = Buffer.from(normalized, 'base64url')
    if (blob.length <= 32) return null
    const raw = blob.subarray(0, blob.length - 32)
    const sig = blob.subarray(blob.length - 32)
    const expected = createHmac('sha256', derivedSecret).update(raw).digest()
    if (sig.length !== expected.length || !timingSafeEqual(sig, expected)) return null
    const payload = JSON.parse(raw.toString('utf8'))
    const nowSec = Math.floor(Date.now() / 1000)
    if (!payload || payload.kind !== expectedKind || Number(payload.exp || 0) <= nowSec) return null
    return payload
  } catch {
    return null
  }
}

export function candidateHermesBinaries(osHomeDir, hermesHome, platform = process.platform) {
  const envBin = String(process.env.QUAY_HERMES_BIN || '').trim()
  const out = []
  if (envBin) out.push(envBin)
  if (platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(osHomeDir, 'AppData', 'Local')
    const userProfile = process.env.USERPROFILE || osHomeDir
    out.push(
      path.join(hermesHome, 'hermes-agent', '.hermes', 'Scripts', 'hermes.exe'),
      path.join(hermesHome, 'hermes-agent', '.venv', 'Scripts', 'hermes.exe'),
      path.join(userProfile, '.local', 'bin', 'hermes.exe'),
      path.join(userProfile, '.local', 'bin', 'hermes.cmd'),
      path.join(localAppData, 'Programs', 'Hermes', 'hermes.exe'),
      'hermes.exe',
      'hermes.cmd',
      'hermes',
    )
    return out
  }
  out.push(
    path.join(osHomeDir, '.local', 'bin', 'hermes'),
    path.join(hermesHome, 'hermes-agent', '.hermes', 'bin', 'hermes'),
    path.join(hermesHome, 'hermes-agent', '.venv', 'bin', 'hermes'),
    '/opt/homebrew/bin/hermes',
    '/usr/local/bin/hermes',
    '/usr/bin/hermes',
    'hermes',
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

export function hermesHomeHash(canonicalHome, platform = process.platform) {
  const normalized = platform === 'win32'
    ? String(canonicalHome).replace(/\//g, '\\').toLowerCase()
    : String(canonicalHome)
  return createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 16)
}

/**
 * 解析 Hermes 本地控制套接字路径（遵循 Hermes Local Control Socket 公共客户端契约）：
 * - POSIX：`<home>/gateway.sock`（校验当前 UID 与 0600 权限）或 `<home>/gateway.sock.path` 指针；
 * - Windows：`\\.\pipe\hermes-gateway-<sha256(normcase(home))[:16]>`。
 */
export function resolveHermesControlSocketPath(hermesHome, platform = process.platform) {
  let realHome = path.resolve(hermesHome)
  try {
    if (existsSync(realHome)) realHome = realpathSync(realHome)
  } catch {}

  if (platform === 'win32') {
    return {
      realHome,
      socketPath: `\\\\.\\pipe\\hermes-gateway-${hermesHomeHash(realHome, 'win32')}`,
    }
  }

  if (!existsSync(realHome)) return { realHome, socketPath: '' }
  const myUid = typeof process.getuid === 'function' ? process.getuid() : null

  const checkPrivateNode = (targetPath, expectedKind) => {
    const st = lstatSync(targetPath)
    if (expectedKind === 'socket' && !st.isSocket()) return false
    if (expectedKind === 'file' && !st.isFile()) return false
    if (expectedKind === 'dir' && !st.isDirectory()) return false
    if (myUid !== null && st.uid !== myUid) return false
    if ((st.mode & 0o077) !== 0) return false
    return true
  }

  const directSock = path.join(realHome, 'gateway.sock')
  let directExists = false
  try {
    lstatSync(directSock)
    directExists = true
  } catch {}

  if (directExists && checkPrivateNode(directSock, 'socket')) {
    return { realHome, socketPath: directSock }
  }

  const pointerFile = path.join(realHome, 'gateway.sock.path')
  try {
    if (existsSync(pointerFile) && checkPrivateNode(pointerFile, 'file')) {
      const raw = readFileSync(pointerFile)
      if (raw.length > 0 && raw.length <= 4096) {
        const target = raw.toString('utf8').trim()
        const expectedParent = `hermes-gw-${hermesHomeHash(realHome, platform)}`
        if (
          path.isAbsolute(target)
          && path.basename(target) === 'control.sock'
          && path.basename(path.dirname(target)) === expectedParent
          && checkPrivateNode(path.dirname(target), 'dir')
          && checkPrivateNode(target, 'socket')
        ) {
          return { realHome, socketPath: target }
        }
      }
    }
  } catch {}

  return { realHome, socketPath: '' }
}

/** 向 Hermes 本地控制套接字发送单次 JSON 行请求并读取单行响应。 */
export function callHermesControlSocket(socketPath, requestObj, timeoutMs = 3_500) {
  return new Promise((resolve, reject) => {
    if (!socketPath) return reject(new Error('hermes control socket path empty'))
    const sock = net.connect({ path: socketPath })
    let settled = false
    const chunks = []
    let totalBytes = 0

    const finish = (err, data) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { sock.destroy() } catch {}
      if (err) reject(err)
      else resolve(data)
    }

    const timer = setTimeout(() => finish(new Error('hermes control socket timeout')), timeoutMs)

    sock.once('error', (err) => finish(err))
    sock.once('connect', () => {
      sock.write(`${JSON.stringify(requestObj)}\n`)
    })
    sock.on('data', (chunk) => {
      chunks.push(chunk)
      totalBytes += chunk.length
      if (totalBytes > 524_288) {
        finish(new Error('hermes control response oversized'))
        return
      }
      const nl = chunk.indexOf(0x0a)
      if (nl >= 0) {
        const line = Buffer.concat(chunks).toString('utf8').split('\n')[0].trim()
        try {
          finish(null, JSON.parse(line))
        } catch (err) {
          finish(new Error(`invalid hermes control json: ${String(err?.message || err)}`))
        }
      }
    })
    sock.once('end', () => {
      if (settled) return
      const line = Buffer.concat(chunks).toString('utf8').split('\n')[0].trim()
      if (!line) return finish(new Error('empty hermes control response'))
      try {
        finish(null, JSON.parse(line))
      } catch (err) {
        finish(new Error(`invalid hermes control json: ${String(err?.message || err)}`))
      }
    })
  })
}

function httpGetJson(urlStr, headers = {}, timeoutMs = 2_000) {
  return new Promise((resolve) => {
    let parsed
    try {
      parsed = new URL(urlStr)
    } catch {
      resolve(null)
      return
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number(parsed.port || 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          accept: 'application/json',
          ...headers,
        },
      },
      (res) => {
        const chunks = []
        let size = 0
        res.on('data', (c) => {
          size += c.length
          if (size <= 256 * 1024) chunks.push(c)
        })
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try { json = JSON.parse(text) } catch {}
          resolve({ status: res.statusCode || 0, json, text })
        })
      },
    )
    req.on('timeout', () => {
      req.destroy()
      resolve(null)
    })
    req.on('error', () => resolve(null))
    req.end()
  })
}

function connectLocalHermesWs({ host, port, wsPath, subprotocols = [], headers = {}, timeoutMs = 8_000 }) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port })
    sock.setNoDelay?.(true)
    const wsKey = randomBytes(16).toString('base64')
    const expectedAccept = acceptKey(wsKey)
    let settled = false
    let headerBuf = Buffer.alloc(0)

    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      try { sock.destroy() } catch {}
      reject(new Error('hermes local websocket handshake timeout'))
    }, timeoutMs)

    const fail = (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try { sock.destroy() } catch {}
      reject(err instanceof Error ? err : new Error(String(err)))
    }

    sock.once('error', fail)
    sock.once('close', () => fail(new Error('hermes local websocket closed before upgrade')))
    sock.once('connect', () => {
      const lines = [
        `GET ${wsPath} HTTP/1.1`,
        `Host: ${host}:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
      ]
      if (subprotocols.length > 0) {
        lines.push(`Sec-WebSocket-Protocol: ${subprotocols.join(', ')}`)
      }
      for (const [k, v] of Object.entries(headers)) {
        if (v === undefined || v === null || v === '') continue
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
        if (headerBuf.length > 32 * 1024) fail(new Error('hermes websocket header too large'))
        return
      }
      sock.off('data', onData)
      const headText = headerBuf.subarray(0, sep).toString('latin1')
      const leftover = headerBuf.subarray(sep + 4)
      const firstLine = headText.split('\r\n')[0] || ''
      if (!/^HTTP\/1\.1\s+101\b/i.test(firstLine)) {
        return fail(new Error(`hermes websocket upgrade rejected: ${firstLine}`))
      }
      const acceptMatch = headText.match(/^sec-websocket-accept:\s*([^\r\n]+)/im)
      if (!acceptMatch || acceptMatch[1].trim() !== expectedAccept) {
        return fail(new Error('hermes websocket invalid accept key'))
      }
      const protoMatch = headText.match(/^sec-websocket-protocol:\s*([^\r\n]+)/im)
      settled = true
      clearTimeout(timer)
      resolve({
        socket: sock,
        leftover,
        selectedSubprotocol: protoMatch ? protoMatch[1].trim() : '',
      })
    }
    sock.on('data', onData)
  })
}

function parseCookies(cookieHeader) {
  const out = {}
  for (const part of String(cookieHeader || '').split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim()
  }
  return out
}

function s256Pkce(verifier) {
  return createHash('sha256').update(String(verifier), 'ascii').digest('base64url')
}

function yamlSingleQuote(value) {
  return `'${String(value ?? '').replace(/'/g, "''")}'`
}

/**
 * 将 Hermes 账号密码以 `scrypt` 哈希写入 `<hermesHome>/config.yaml` 的 `dashboard.basic_auth`，
 * 与 `hermes webapp password` / `plugins.dashboard_auth.basic` 完全同构（绝不写入明文密码）。
 */
export function writeHermesBasicAuthConfig({ hermesHome, username, password }) {
  const cleanUser = String(username || '').trim()
  const cleanPwd = String(password || '')
  if (!cleanUser || /\s/.test(cleanUser)) {
    throw new Error('Hermes 用户名不能为空且不能包含空白字符')
  }
  if (!cleanPwd) {
    throw new Error('Hermes 密码不能为空')
  }
  if (Buffer.byteLength(cleanPwd, 'utf8') > 1024) {
    throw new Error('Hermes 密码长度不能超过 1024 字节')
  }

  mkdirSync(hermesHome, { recursive: true, mode: 0o700 })
  const cfgPath = path.join(hermesHome, 'config.yaml')
  const existingText = existsSync(cfgPath) ? readFileSync(cfgPath, 'utf8') : ''
  const parsed = parseHermesConfigSections(existingText)
  const existingSecret = String(parsed.basicAuth.secret || '').trim()
  const secret = existingSecret && !UNEXPANDED_SHELL_MARKERS.some((m) => existingSecret.includes(m))
    ? existingSecret
    : randomBytes(32).toString('base64url')
  const passwordHash = hashHermesPassword(cleanPwd)

  const blockLines = [
    '  basic_auth:',
    `    username: ${yamlSingleQuote(cleanUser)}`,
    `    password_hash: ${yamlSingleQuote(passwordHash)}`,
    "    password: ''",
    `    secret: ${yamlSingleQuote(secret)}`,
  ]

  let nextText
  if (!existingText.trim()) {
    nextText = `dashboard:\n${blockLines.join('\n')}\n`
  } else {
    const lines = existingText.split(/\r?\n/)
    const dashIdx = lines.findIndex((l) => /^dashboard:\s*(?:#.*)?$/.test(l))
    if (dashIdx < 0) {
      const suffix = existingText.endsWith('\n') ? '' : '\n'
      nextText = `${existingText}${suffix}\ndashboard:\n${blockLines.join('\n')}\n`
    } else {
      let dashEnd = lines.length
      for (let i = dashIdx + 1; i < lines.length; i += 1) {
        const line = lines[i]
        if (line.trim() && !line.trim().startsWith('#') && !/^\s/.test(line)) {
          dashEnd = i
          break
        }
      }
      let basicIdx = -1
      let basicIndent = 2
      for (let i = dashIdx + 1; i < dashEnd; i += 1) {
        const m = lines[i].match(/^(\s+)basic_auth:\s*(?:#.*)?$/)
        if (m) {
          basicIdx = i
          basicIndent = m[1].length
          break
        }
      }
      const pad = ' '.repeat(basicIndent)
      const childPad = ' '.repeat(basicIndent + 2)
      const formattedBlock = [
        `${pad}basic_auth:`,
        `${childPad}username: ${yamlSingleQuote(cleanUser)}`,
        `${childPad}password_hash: ${yamlSingleQuote(passwordHash)}`,
        `${childPad}password: ''`,
        `${childPad}secret: ${yamlSingleQuote(secret)}`,
      ]
      if (basicIdx < 0) {
        lines.splice(dashIdx + 1, 0, ...formattedBlock)
      } else {
        let basicEnd = dashEnd
        for (let i = basicIdx + 1; i < dashEnd; i += 1) {
          const line = lines[i]
          if (!line.trim() || line.trim().startsWith('#')) continue
          const ind = (line.match(/^(\s*)/)?.[1] || '').length
          if (ind <= basicIndent) {
            basicEnd = i
            break
          }
        }
        lines.splice(basicIdx, basicEnd - basicIdx, ...formattedBlock)
      }
      nextText = lines.join('\n')
      if (!nextText.endsWith('\n')) nextText += '\n'
    }
  }

  const tmpPath = `${cfgPath}.${process.pid}.${Date.now()}.tmp`
  try {
    writeFileSync(tmpPath, nextText, { encoding: 'utf8', mode: 0o600 })
    if (process.platform !== 'win32') {
      try { chmodSync(tmpPath, 0o600) } catch {}
    }
    renameSync(tmpPath, cfgPath)
  } catch (err) {
    try { rmSync(tmpPath, { force: true }) } catch {}
    throw err
  }

  return { username: cleanUser, configured: true }
}

export function createHermesBridge({
  osHomeDir = os.homedir(),
  hermesHome = '',
  hermesPort = 0,
  platform = process.platform,
  logger = console,
  discoverHermesOverride = null,
} = {}) {
  const localHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 32, maxFreeSockets: 8, keepAliveMsecs: 60_000 })
  const fallbackProcessSecret = randomBytes(32)
  let discoveryCache = null
  let discoveryCachedAt = 0

  const pwRateBuckets = new Map()
  const basicHeaderCache = new Map()
  const wsTickets = new Map()
  const nativePending = new Map()
  const nativeCodes = new Map()
  const nativeLogins = new Map()

  let credCacheKey = ''
  let credCacheVal = null
  let inMemoryPlainHashCache = { raw: '', hash: '' }

  function resolveEffectiveHermesHome() {
    const explicit = String(hermesHome || process.env.HERMES_HOME || '').trim()
    if (explicit) {
      return explicit.startsWith('~/') || explicit.startsWith('~\\')
        ? path.resolve(osHomeDir, explicit.slice(2))
        : path.resolve(explicit)
    }
    return path.join(osHomeDir, '.hermes')
  }

  function statSignature(filePath) {
    try {
      if (!existsSync(filePath)) return 'missing'
      const st = statSync(filePath)
      return `${st.mtimeMs}:${st.size}`
    } catch {
      return 'err'
    }
  }

  /**
   * 读取宿主机 Hermes `dashboard.basic_auth` 账号密码配置（完全遵循 Hermes `basic._settings` 优先级）。
   */
  function loadHermesAuthConfig() {
    const home = resolveEffectiveHermesHome()
    const cfgPath = path.join(home, 'config.yaml')
    const envPath = path.join(home, '.env')
    const envSig = [
      process.env.HERMES_DASHBOARD_BASIC_AUTH_USERNAME || '',
      process.env.HERMES_DASHBOARD_BASIC_AUTH_PASSWORD ? 'pw:set' : '',
      process.env.HERMES_DASHBOARD_BASIC_AUTH_PASSWORD_HASH || '',
      process.env.HERMES_DASHBOARD_BASIC_AUTH_SECRET ? 'sec:set' : '',
      process.env.HERMES_DASHBOARD_BASIC_AUTH_TTL_SECONDS || '',
    ].join('|')
    const nextKey = `${home}|${statSignature(cfgPath)}|${statSignature(envPath)}|${envSig}`
    if (credCacheVal && credCacheKey === nextKey) {
      return credCacheVal
    }

    const dotEnv = existsSync(envPath)
      ? (() => { try { return parseDotEnvText(readFileSync(envPath, 'utf8')) } catch { return {} } })()
      : {}
    const parsedCfg = existsSync(cfgPath)
      ? (() => { try { return parseHermesConfigSections(readFileSync(cfgPath, 'utf8')) } catch { return { basicAuth: {}, webapp: {}, dashboard: {} } } })()
      : { basicAuth: {}, webapp: {}, dashboard: {} }

    const lookupEnv = (name) => {
      const pVal = String(process.env[name] ?? '').trim()
      if (pVal) return pVal
      return String(dotEnv[name] ?? '').trim()
    }

    const section = parsedCfg.basicAuth || {}
    const readSetting = (envName, cfgKey) => {
      const fromEnv = lookupEnv(envName)
      if (fromEnv) return fromEnv
      return expandEnvRefs(section[cfgKey] ?? '', lookupEnv).trim()
    }

    const username = readSetting('HERMES_DASHBOARD_BASIC_AUTH_USERNAME', 'username')
    let passwordHash = readSetting('HERMES_DASHBOARD_BASIC_AUTH_PASSWORD_HASH', 'password_hash')
    const plaintext = readSetting('HERMES_DASHBOARD_BASIC_AUTH_PASSWORD', 'password')
    const plaintextFromEnv = lookupEnv('HERMES_DASHBOARD_BASIC_AUTH_PASSWORD')
    const rawSecret = readSetting('HERMES_DASHBOARD_BASIC_AUTH_SECRET', 'secret')
    const ttlRaw = readSetting('HERMES_DASHBOARD_BASIC_AUTH_TTL_SECONDS', 'session_ttl_seconds')
    const ttlSeconds = Math.max(60, Number.parseInt(ttlRaw, 10) || DEFAULT_ACCESS_TTL_SEC)

    let credentialId = ''
    if (plaintextFromEnv) {
      credentialId = plaintextFromEnv
      if (inMemoryPlainHashCache.raw !== plaintextFromEnv) {
        inMemoryPlainHashCache = { raw: plaintextFromEnv, hash: hashHermesPassword(plaintextFromEnv) }
      }
      passwordHash = inMemoryPlainHashCache.hash
    } else if (!passwordHash && plaintext) {
      credentialId = plaintext
      if (inMemoryPlainHashCache.raw !== plaintext) {
        inMemoryPlainHashCache = { raw: plaintext, hash: hashHermesPassword(plaintext) }
      }
      passwordHash = inMemoryPlainHashCache.hash
    }

    const validHash = Boolean(username && passwordHash && parseHermesPasswordHash(passwordHash))
    let derivedSecret = null
    let credFingerprint = ''
    if (validHash) {
      const baseSecret = decodeSigningSecret(rawSecret, fallbackProcessSecret)
      const binding = Buffer.concat([
        Buffer.from('hermes-dashboard-basic-session\0', 'utf8'),
        Buffer.from(username, 'utf8'),
        Buffer.from('\0', 'utf8'),
        Buffer.from(credentialId || passwordHash, 'utf8'),
      ])
      derivedSecret = createHmac('sha256', baseSecret).update(binding).digest()
      credFingerprint = createHash('sha256').update(derivedSecret).digest('hex').slice(0, 24)
    }

    const configuredPort = Number(hermesPort)
      || Number(parsedCfg.webapp?.port)
      || Number(parsedCfg.dashboard?.port)
      || DEFAULT_HERMES_WEBAPP_PORT

    credCacheKey = nextKey
    credCacheVal = {
      hermesHome: home,
      configured: validHash,
      username: validHash ? username : (username || ''),
      passwordHash: validHash ? passwordHash : '',
      derivedSecret,
      credFingerprint,
      ttlSeconds,
      configuredPort,
      revokedFilePath: path.join(home, 'dashboard_auth', 'basic-revoked-sessions.json'),
    }
    return credCacheVal
  }

  function loadRevokedSids(revokedFilePath) {
    try {
      if (!existsSync(revokedFilePath)) return {}
      const parsed = JSON.parse(readFileSync(revokedFilePath, 'utf8'))
      return parsed && typeof parsed === 'object' ? parsed : {}
    } catch {
      return {}
    }
  }

  function isSidRevoked(sid, authCfg) {
    if (!sid) return true
    const revoked = loadRevokedSids(authCfg.revokedFilePath)
    const exp = Number(revoked[String(sid)] || 0)
    return exp > Math.floor(Date.now() / 1000)
  }

  function revokeSid(sid, authCfg) {
    if (!sid || !authCfg?.revokedFilePath) return false
    const nowSec = Math.floor(Date.now() / 1000)
    const current = loadRevokedSids(authCfg.revokedFilePath)
    const next = {}
    for (const [k, v] of Object.entries(current)) {
      if (Number(v) > nowSec) next[k] = Number(v)
    }
    next[String(sid)] = nowSec + Math.max(authCfg.ttlSeconds, REFRESH_TTL_SEC)
    try {
      mkdirSync(path.dirname(authCfg.revokedFilePath), { recursive: true, mode: 0o700 })
      writeJsonAtomic(authCfg.revokedFilePath, next, { mode: 0o600 })
      return true
    } catch {
      return false
    }
  }

  function checkRateLimited(bucketKey) {
    const now = Date.now()
    const cutoff = now - PW_RATE_WINDOW_MS
    const key = String(bucketKey || 'default')
    if (pwRateBuckets.size > 1024 && !pwRateBuckets.has(key)) {
      for (const [k, arr] of pwRateBuckets.entries()) {
        const filtered = arr.filter((t) => t > cutoff)
        if (filtered.length === 0) pwRateBuckets.delete(k)
        else pwRateBuckets.set(k, filtered)
      }
    }
    const bucket = (pwRateBuckets.get(key) || []).filter((t) => t > cutoff)
    if (bucket.length >= PW_RATE_MAX_ATTEMPTS) {
      pwRateBuckets.set(key, bucket)
      return true
    }
    bucket.push(now)
    pwRateBuckets.set(key, bucket)
    return false
  }

  function authenticateUsernamePassword(username, password, authCfg) {
    const userOk = constantTimeStringEqual(String(username ?? ''), authCfg.username)
    const passOk = verifyHermesPassword(String(password ?? ''), userOk ? authCfg.passwordHash : DUMMY_PASSWORD_HASH)
    if (!userOk || !passOk) return null
    return mintHermesSession(authCfg.username, authCfg)
  }

  function mintHermesSession(userId, authCfg, existingSid = '') {
    const nowSec = Math.floor(Date.now() / 1000)
    const expSec = nowSec + authCfg.ttlSeconds
    const refreshExpSec = nowSec + REFRESH_TTL_SEC
    const jti = randomBytes(16).toString('base64url')
    const sid = existingSid || randomBytes(16).toString('base64url')
    const claims = { sub: userId, jti, sid }
    return {
      user_id: userId,
      email: '',
      display_name: userId,
      org_id: '',
      provider: 'basic',
      sid,
      expires_at: expSec,
      access_token: signHermesToken({ ...claims, kind: 'access', exp: expSec }, authCfg.derivedSecret),
      refresh_token: signHermesToken({ ...claims, kind: 'refresh', exp: refreshExpSec }, authCfg.derivedSecret),
    }
  }

  function verifyAccessToken(accessToken, authCfg) {
    if (!authCfg?.configured || !authCfg.derivedSecret) return null
    const payload = unsignHermesToken(accessToken, authCfg.derivedSecret, 'access')
    if (!payload || isSidRevoked(payload.sid, authCfg)) return null
    return {
      user_id: String(payload.sub || authCfg.username),
      email: '',
      display_name: String(payload.sub || authCfg.username),
      org_id: '',
      provider: 'basic',
      sid: String(payload.sid),
      expires_at: Number(payload.exp),
    }
  }

  function refreshFromToken(refreshToken, authCfg) {
    if (!authCfg?.configured || !authCfg.derivedSecret) return null
    const payload = unsignHermesToken(refreshToken, authCfg.derivedSecret, 'refresh')
    if (!payload || isSidRevoked(payload.sid, authCfg)) return null
    return mintHermesSession(String(payload.sub || authCfg.username), authCfg, String(payload.sid))
  }

  function verifyBasicAuthorizationHeader(authHeader, authCfg, rateBucketKey) {
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Basic ')) return null
    if (!authCfg?.configured) return null
    const cacheKey = createHash('sha256')
      .update(`${authCfg.credFingerprint}\0${authHeader}`, 'utf8')
      .digest('hex')
    const cachedExp = basicHeaderCache.get(cacheKey)
    if (cachedExp && cachedExp > Date.now()) {
      return {
        user_id: authCfg.username,
        email: '',
        display_name: authCfg.username,
        org_id: '',
        provider: 'basic',
        sid: 'http-basic',
        expires_at: Math.floor(cachedExp / 1000),
      }
    }
    let decoded = ''
    try {
      decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8')
    } catch {
      return null
    }
    const colon = decoded.indexOf(':')
    if (colon <= 0) return null
    if (checkRateLimited(rateBucketKey)) return { rateLimited: true }
    const user = decoded.slice(0, colon)
    const pass = decoded.slice(colon + 1)
    const session = authenticateUsernamePassword(user, pass, authCfg)
    if (!session) return null
    const ttlMs = Math.min(5 * 60_000, authCfg.ttlSeconds * 1000)
    basicHeaderCache.set(cacheKey, Date.now() + ttlMs)
    return session
  }

  function authenticateRequestHeaders(headers = {}, authCfg, rateBucketKey = 'default') {
    if (!authCfg?.configured) return { session: null, rotatedCookies: null, rateLimited: false }
    const authHeader = String(headers.authorization || headers.Authorization || '').trim()
    if (authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim()
      return { session: verifyAccessToken(token, authCfg), rotatedCookies: null, rateLimited: false }
    }
    if (authHeader.startsWith('Basic ')) {
      const basicRes = verifyBasicAuthorizationHeader(authHeader, authCfg, rateBucketKey)
      if (basicRes?.rateLimited) return { session: null, rotatedCookies: null, rateLimited: true }
      return { session: basicRes, rotatedCookies: null, rateLimited: false }
    }
    const cookies = parseCookies(headers.cookie || headers.Cookie || '')
    const at = cookies.hermes_session_at || ''
    if (at) {
      const verified = verifyAccessToken(at, authCfg)
      if (verified) return { session: verified, rotatedCookies: null, rateLimited: false }
    }
    const rt = cookies.hermes_session_rt || ''
    if (rt) {
      const refreshed = refreshFromToken(rt, authCfg)
      if (refreshed) {
        return {
          session: refreshed,
          rotatedCookies: buildSessionSetCookies(refreshed, authCfg.ttlSeconds),
          rateLimited: false,
        }
      }
    }
    return { session: null, rotatedCookies: null, rateLimited: false }
  }

  function buildSessionSetCookies(session, ttlSeconds) {
    const base = 'Path=/__agent/hermes; HttpOnly; SameSite=Lax'
    return [
      `hermes_session_at=${session.access_token}; Max-Age=${ttlSeconds}; ${base}`,
      `hermes_session_rt=${session.refresh_token}; Max-Age=${REFRESH_TTL_SEC}; ${base}`,
      `hermes_session_provider=basic; Max-Age=${REFRESH_TTL_SEC}; ${base}`,
    ]
  }

  function buildClearSessionCookies() {
    const base = 'Path=/__agent/hermes; HttpOnly; SameSite=Lax; Max-Age=0'
    return [
      `hermes_session_at=; ${base}`,
      `hermes_session_rt=; ${base}`,
      `hermes_session_provider=; ${base}`,
      `hermes_session_pkce=; ${base}`,
    ]
  }

  function gcEphemeralStores() {
    const now = Date.now()
    for (const [k, v] of wsTickets.entries()) {
      if (v.expiresAtMs <= now) wsTickets.delete(k)
    }
    for (const [k, v] of nativePending.entries()) {
      if (v.expiresAtMs <= now) nativePending.delete(k)
    }
    for (const [k, v] of nativeCodes.entries()) {
      if (v.expiresAtMs <= now) nativeCodes.delete(k)
    }
    for (const [k, v] of nativeLogins.entries()) {
      if (v.expiresAtMs <= now) nativeLogins.delete(k)
    }
  }

  function mintBridgeWsTicket({ session, socket = 'gateway', profile = '', plugin = '' }) {
    gcEphemeralStores()
    const ticket = randomBytes(24).toString('base64url')
    wsTickets.set(ticket, {
      userId: session.user_id,
      sid: session.sid,
      socket,
      profile,
      plugin,
      expiresAtMs: Date.now() + WS_TICKET_TTL_SEC * 1000,
    })
    return ticket
  }

  function consumeBridgeWsTicket(ticket, authCfg) {
    gcEphemeralStores()
    if (!ticket) return null
    const entry = wsTickets.get(ticket)
    wsTickets.delete(ticket)
    if (!entry || entry.expiresAtMs <= Date.now()) return null
    if (entry.sid && entry.sid !== 'http-basic' && isSidRevoked(entry.sid, authCfg)) return null
    return entry
  }

  // ───────────────────────────── 本地 Hermes 网关发现与控制票据签发 ─────────────────────────────

  async function resolveViaControlSocket(realHome, socketPath) {
    const reply = await callHermesControlSocket(socketPath, {
      protocol: 1,
      id: 1,
      verb: 'resolve-profile',
      params: { home: realHome },
    })
    if (reply?.ok && reply.result?.attachable && reply.result?.endpoint?.api_origin) {
      const ep = reply.result.endpoint
      return {
        available: true,
        running: true,
        transportMode: 'CONTROL_SOCKET',
        hermesHome: realHome,
        socketPath,
        profileId: String(ep.profile_id || realHome),
        instanceId: String(ep.instance_id || ''),
        apiOrigin: String(ep.api_origin).replace(/\/+$/, ''),
        wsUrl: String(ep.ws_url || `${String(ep.api_origin).replace(/^http/, 'ws')}/api/ws`),
        wsProtocol: String(ep.ws_protocol || GATEWAY_WS_PROTOCOL),
        ticketProtocolPrefix: String(ep.ticket_protocol_prefix || GATEWAY_WS_TICKET_PREFIX),
        codeSha: String(ep.code_sha || ''),
        state: String(reply.result.state || 'ready'),
      }
    }
    if (reply && !reply.ok && String(reply.error || '').includes("unknown verb: 'resolve-profile'")) {
      const idReply = await callHermesControlSocket(socketPath, {
        protocol: 1,
        id: 1,
        verb: 'identify',
      })
      if (idReply?.ok && idReply.result?.state === 'ready' && idReply.result?.api_origin) {
        const res = idReply.result
        return {
          available: true,
          running: true,
          transportMode: 'CONTROL_SOCKET',
          hermesHome: realHome,
          socketPath,
          profileId: realHome,
          instanceId: String(res.instance_id || ''),
          apiOrigin: String(res.api_origin).replace(/\/+$/, ''),
          wsUrl: `${String(res.api_origin).replace(/^http/, 'ws').replace(/\/+$/, '')}/api/ws`,
          wsProtocol: GATEWAY_WS_PROTOCOL,
          ticketProtocolPrefix: GATEWAY_WS_TICKET_PREFIX,
          codeSha: String(res.code_sha || ''),
          state: 'ready',
        }
      }
    }
    return null
  }

  async function ensureHermesStartedViaCli(hermesBin, realHome) {
    return new Promise((resolve) => {
      const child = spawn(hermesBin, ['gateway', 'ensure', '--no-replace', '--json'], {
        env: { ...process.env, HERMES_HOME: realHome },
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        shell: platform === 'win32' && hermesBin.toLowerCase().endsWith('.cmd'),
      })
      let stdout = ''
      const timer = setTimeout(() => {
        try { child.kill() } catch {}
        resolve(null)
      }, 20_000)
      child.stdout?.on('data', (c) => {
        stdout += c.toString('utf8')
        if (stdout.length > 65_536) stdout = stdout.slice(0, 65_536)
      })
      child.on('error', () => {
        clearTimeout(timer)
        resolve(null)
      })
      child.on('close', (code) => {
        clearTimeout(timer)
        if (code !== 0) return resolve(null)
        try {
          const parsed = JSON.parse(stdout.trim().split(/\r?\n/).pop() || '{}')
          resolve(parsed)
        } catch {
          resolve(null)
        }
      })
    })
  }

  async function discoverHermes({ forceRefresh = false, allowLaunch = false } = {}) {
    if (typeof discoverHermesOverride === 'function') {
      return discoverHermesOverride({ forceRefresh, allowLaunch })
    }
    if (!forceRefresh && discoveryCache && discoveryCache.running && Date.now() - discoveryCachedAt < 8_000) {
      return discoveryCache
    }

    const authCfg = loadHermesAuthConfig()
    const { realHome, socketPath } = resolveHermesControlSocketPath(authCfg.hermesHome, platform)
    const hermesBin = findFirstExistingBinary(candidateHermesBinaries(osHomeDir, realHome, platform))

    if (socketPath) {
      try {
        const hit = await resolveViaControlSocket(realHome, socketPath)
        if (hit) {
          discoveryCache = { ...hit, binary: hermesBin }
          discoveryCachedAt = Date.now()
          return discoveryCache
        }
      } catch {}
    }

    const candidatePort = Number(hermesPort) || authCfg.configuredPort || DEFAULT_HERMES_WEBAPP_PORT
    if (candidatePort > 0) {
      const probe = await httpGetJson(`http://127.0.0.1:${candidatePort}/api/status`, {}, 1_500)
      if (probe && (probe.status === 200 || probe.status === 401)) {
        const origin = `http://127.0.0.1:${candidatePort}`
        const sessionTokenFile = path.join(realHome, 'webapp', 'session-token')
        let localSessionToken = ''
        try {
          if (existsSync(sessionTokenFile)) {
            localSessionToken = readFileSync(sessionTokenFile, 'utf8').trim()
          }
        } catch {}
        discoveryCache = {
          available: true,
          running: true,
          transportMode: 'HTTP_DIRECT',
          hermesHome: realHome,
          socketPath: '',
          profileId: realHome,
          instanceId: '',
          apiOrigin: origin,
          wsUrl: `ws://127.0.0.1:${candidatePort}/api/ws`,
          wsProtocol: GATEWAY_WS_PROTOCOL,
          ticketProtocolPrefix: GATEWAY_WS_TICKET_PREFIX,
          codeSha: String(probe.json?.code_sha || ''),
          upstreamAuthRequired: Boolean(probe.json?.auth_required),
          localSessionToken,
          binary: hermesBin,
          state: 'ready',
        }
        discoveryCachedAt = Date.now()
        return discoveryCache
      }
    }

    if (allowLaunch && hermesBin) {
      const ensured = await ensureHermesStartedViaCli(hermesBin, realHome)
      const refreshedSock = resolveHermesControlSocketPath(realHome, platform)
      if (refreshedSock.socketPath) {
        try {
          const hit = await resolveViaControlSocket(realHome, refreshedSock.socketPath)
          if (hit) {
            discoveryCache = { ...hit, binary: hermesBin }
            discoveryCachedAt = Date.now()
            return discoveryCache
          }
        } catch {}
      }
      if (ensured?.state === 'ready' && ensured?.endpoint?.api_origin) {
        const ep = ensured.endpoint
        discoveryCache = {
          available: true,
          running: true,
          transportMode: 'CLI_ENSURE',
          hermesHome: realHome,
          socketPath: refreshedSock.socketPath || '',
          profileId: String(ep.profile_id || realHome),
          instanceId: String(ep.instance_id || ''),
          apiOrigin: String(ep.api_origin).replace(/\/+$/, ''),
          wsUrl: `${String(ep.api_origin).replace(/^http/, 'ws').replace(/\/+$/, '')}/api/ws`,
          wsProtocol: GATEWAY_WS_PROTOCOL,
          ticketProtocolPrefix: GATEWAY_WS_TICKET_PREFIX,
          codeSha: String(ep.code_sha || ''),
          binary: hermesBin,
          state: 'ready',
        }
        discoveryCachedAt = Date.now()
        return discoveryCache
      }
    }

    return {
      available: Boolean(hermesBin),
      running: false,
      transportMode: hermesBin ? 'CLI_STANDBY' : 'UNAVAILABLE',
      hermesHome: realHome,
      socketPath: '',
      profileId: realHome,
      instanceId: '',
      apiOrigin: '',
      wsUrl: '',
      wsProtocol: GATEWAY_WS_PROTOCOL,
      ticketProtocolPrefix: GATEWAY_WS_TICKET_PREFIX,
      codeSha: '',
      binary: hermesBin,
      state: 'absent',
    }
  }

  async function probeHermesStatus() {
    const authCfg = loadHermesAuthConfig()
    const target = await discoverHermes({ forceRefresh: false, allowLaunch: false }).catch(() => null)
    let codeVersion = ''
    try {
      const stateFile = path.join(authCfg.hermesHome, 'gateway_state.json')
      if (existsSync(stateFile)) {
        const st = JSON.parse(readFileSync(stateFile, 'utf8'))
        codeVersion = String(st?.code_version || '')
      }
    } catch {}
    return {
      available: Boolean(target?.available || target?.running),
      running: Boolean(target?.running),
      transportMode: target?.transportMode || 'UNAVAILABLE',
      apiOrigin: target?.apiOrigin || '',
      hermesHome: authCfg.hermesHome,
      codeVersion,
      codeSha: target?.codeSha ? target.codeSha.slice(0, 12) : '',
      authMode: 'basic',
      authConfigured: Boolean(authCfg.configured),
      username: authCfg.username || '',
    }
  }

  async function resolveProfileIdForSelector(target, profileSelector) {
    const clean = String(profileSelector || '').trim()
    if (!clean || clean === 'default' || clean === 'current') {
      return target.profileId
    }
    if (!PROFILE_NAME_RE.test(clean) || !target.socketPath) {
      return target.profileId
    }
    const candidateHome = path.join(target.hermesHome, 'profiles', clean)
    if (!existsSync(candidateHome)) return target.profileId
    let resolvedHome = candidateHome
    try { resolvedHome = realpathSync(candidateHome) } catch {}
    const reply = await callHermesControlSocket(target.socketPath, {
      protocol: 1,
      id: 1,
      verb: 'resolve-profile',
      params: { home: resolvedHome },
    })
    if (reply?.ok && reply.result?.attachable && reply.result?.endpoint?.profile_id) {
      return String(reply.result.endpoint.profile_id)
    }
    return resolvedHome
  }

  async function mintLocalNativeTicket(target, { purpose = 'native-http', profileSelector = '' } = {}) {
    if (typeof target?.mintTicket === 'function') {
      return target.mintTicket({ purpose, profileSelector })
    }
    if (!target?.socketPath || !target?.instanceId) {
      throw new Error('local hermes control socket unavailable for ticket mint')
    }
    const targetProfileId = await resolveProfileIdForSelector(target, profileSelector)
    const reply = await callHermesControlSocket(target.socketPath, {
      protocol: 1,
      id: 2,
      verb: 'session-ticket',
      params: {
        profile_id: targetProfileId,
        instance_id: target.instanceId,
        purpose,
      },
    })
    if (!reply?.ok || !reply.result?.ticket) {
      const errMsg = String(reply?.error || 'hermes session-ticket rejected')
      const err = new Error(errMsg)
      if (errMsg.includes('stale runtime instance')) err.code = 'STALE_HERMES_INSTANCE'
      throw err
    }
    return String(reply.result.ticket)
  }

  // ───────────────────────────── E2EE HTTP 处理器 ─────────────────────────────

  function sendEncryptedJson({ writeFrame, finish }, status, obj, extraHeaders = {}) {
    const body = Buffer.from(JSON.stringify(obj), 'utf8')
    writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({
      s: status,
      h: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store, no-cache, must-revalidate',
        ...extraHeaders,
      },
    })))
    writeFrame(FRAME_DATA, body)
    finish({ t: 'end' })
  }

  function parseJsonBody(bodyBuffer) {
    if (!bodyBuffer || bodyBuffer.length === 0) return {}
    try {
      const parsed = JSON.parse(bodyBuffer.toString('utf8'))
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
    } catch {
      return null
    }
  }

  function stripHermesPrefix(pathname) {
    if (pathname === HERMES_AGENT_PREFIX) return '/'
    if (pathname.startsWith(`${HERMES_AGENT_PREFIX}/`)) {
      return pathname.slice(HERMES_AGENT_PREFIX.length) || '/'
    }
    return pathname
  }

  function selectNativeHttpPurpose(method, subPath) {
    const clean = subPath.replace(/\/+$/, '') || '/'
    if (method === 'POST' && clean === '/api/profiles') {
      return 'native-profile-create'
    }
    if ((method === 'PATCH' || method === 'DELETE') && /^\/api\/profiles\/[^/]+$/.test(clean)) {
      const seg = clean.slice('/api/profiles/'.length)
      if (!['active', 'import', 'sessions'].includes(seg)) {
        return 'native-profile-registry'
      }
    }
    return 'native-http'
  }

  function resolveDefaultProfileName(target) {
    const profileId = String(target?.profileId || '').trim()
    const home = String(target?.hermesHome || '').trim()
    if (!profileId || profileId === home) return 'default'
    const profilesRoot = path.join(home, 'profiles')
    if (profileId.startsWith(profilesRoot + path.sep)) {
      const seg = profileId.slice(profilesRoot.length + 1).split(path.sep)[0]
      if (seg && PROFILE_NAME_RE.test(seg)) return seg
    }
    return 'default'
  }

  function normalizeUpstreamQuery(subPath, searchParams, { isNativeHttp = false, defaultProfileName = 'default' } = {}) {
    const next = new URLSearchParams(searchParams)
    const prof = next.get('profile')
    const normProf = prof ? prof.trim().toLowerCase() : ''
    if (isNativeHttp) {
      // Hermes CONTROL_SOCKET native-http 票据严格绑定单 profile：
      // - /api/profiles/sessions 与 /api/profiles/projects/tree 要求显式传入自身 profile（如 default），否则 403 profile_scope_mismatch；
      // - /api/sessions、/api/cron/jobs、/api/fs/ 要求省略 profile=current / profile=all，否则同样 403。
      if (subPath.startsWith('/api/profiles/sessions') || subPath.startsWith('/api/profiles/projects/tree')) {
        if (!normProf || normProf === 'all' || normProf === 'current') {
          next.set('profile', defaultProfileName)
        }
      } else if (normProf === 'current' || normProf === 'all') {
        const aggregatePaths = ['/api/sessions', '/api/profiles/', '/api/cron/jobs', '/api/fs/']
        if (aggregatePaths.some((p) => subPath.startsWith(p))) {
          next.delete('profile')
        }
      }
    } else if (normProf === 'current') {
      const aggregatePaths = ['/api/sessions', '/api/profiles/', '/api/cron/jobs', '/api/fs/']
      if (aggregatePaths.some((p) => subPath.startsWith(p))) {
        next.delete('profile')
      }
    }
    const qs = next.toString()
    return qs ? `${subPath}?${qs}` : subPath
  }

  async function handleHttp(envelope, ctx) {
    const parsedUrl = new URL(envelope.p, 'http://hermes.agent.invalid')
    const subPath = stripHermesPrefix(parsedUrl.pathname)
    const method = String(envelope.m || 'GET').toUpperCase()
    const reqHeaders = envelope.h && typeof envelope.h === 'object' ? envelope.h : {}
    const bodyBuffer = typeof envelope.b === 'string' && envelope.b.length > 0
      ? Buffer.from(envelope.b, 'base64url')
      : null
    const rateKey = ctx.session?.sidB64 || ctx.session?.remote || 'e2e-client'
    const authCfg = loadHermesAuthConfig()

    // 1. 公开认证发现路由：始终声明启用 Hermes 用户名密码认证（basic）
    if (method === 'GET' && subPath === '/api/auth/providers') {
      if (!authCfg.configured) {
        return sendEncryptedJson(ctx, 503, {
          error: 'hermes_auth_not_configured',
          detail: '宿主机尚未配置 Hermes 账号密码（dashboard.basic_auth），请在 acdRemote 控制台或通过 hermes webapp password 设置。',
          providers: [],
        })
      }
      return sendEncryptedJson(ctx, 200, {
        providers: [
          {
            name: 'basic',
            display_name: 'Username & Password',
            supports_password: true,
          },
        ],
      })
    }

    if (method === 'GET' && subPath === '/api/status') {
      const target = await discoverHermes({ allowLaunch: false }).catch(() => null)
      let upstreamJson = {}
      if (target?.running && target.apiOrigin) {
        const up = await httpGetJson(`${target.apiOrigin}/api/status`, {}, 2_000)
        if (up?.json && typeof up.json === 'object') upstreamJson = up.json
      }
      return sendEncryptedJson(ctx, 200, {
        ...upstreamJson,
        ok: Boolean(target?.running || target?.available),
        running: Boolean(target?.running),
        auth_required: true,
        auth_providers: authCfg.configured ? ['basic'] : [],
        basic_auth_configured: Boolean(authCfg.configured),
      })
    }

    // 2. RFC 8252 Native App PKCE 授权起点（供移动端 / 原生客户端走 PKCE + 账号密码登录）
    if (method === 'GET' && subPath === '/auth/native/authorize') {
      if (!authCfg.configured) {
        return sendEncryptedJson(ctx, 503, {
          error: 'hermes_auth_not_configured',
          detail: '宿主机尚未配置 Hermes 账号密码（dashboard.basic_auth）',
        })
      }
      const provider = String(parsedUrl.searchParams.get('provider') || 'basic').trim()
      const codeChallenge = String(parsedUrl.searchParams.get('code_challenge') || '').trim()
      const challengeMethod = String(parsedUrl.searchParams.get('code_challenge_method') || '').trim().toUpperCase()
      const redirectUri = String(parsedUrl.searchParams.get('redirect_uri') || '').trim()
      const clientState = String(parsedUrl.searchParams.get('state') || '')
      if (provider !== 'basic') {
        return sendEncryptedJson(ctx, 404, { detail: `Unknown provider: ${provider}` })
      }
      if (challengeMethod !== 'S256' || !codeChallenge) {
        return sendEncryptedJson(ctx, 400, { detail: 'code_challenge and code_challenge_method=S256 required' })
      }
      let parsedRedirect
      try {
        parsedRedirect = new URL(redirectUri)
      } catch {
        return sendEncryptedJson(ctx, 400, { detail: 'invalid redirect_uri' })
      }
      const isLoopbackRedirect = parsedRedirect.protocol === 'http:'
        && (parsedRedirect.hostname === '127.0.0.1' || parsedRedirect.hostname === '[::1]' || parsedRedirect.hostname === '::1')
      const isQuayScheme = parsedRedirect.protocol === 'quaybot:' || parsedRedirect.protocol === 'quay:' || parsedRedirect.protocol === 'hermes:'
      if (!isLoopbackRedirect && !isQuayScheme) {
        return sendEncryptedJson(ctx, 400, { detail: 'native redirect_uri must use loopback http:// or app scheme' })
      }
      gcEphemeralStores()
      const brokerState = randomBytes(24).toString('base64url')
      nativePending.set(brokerState, {
        codeChallenge,
        redirectUri,
        clientState,
        expiresAtMs: Date.now() + NATIVE_PENDING_TTL_SEC * 1000,
      })
      return sendEncryptedJson(
        ctx,
        302,
        { ok: true, location: `${HERMES_AGENT_PREFIX}/login`, broker_state: brokerState },
        {
          location: `${HERMES_AGENT_PREFIX}/login`,
          'x-hermes-pkce-broker': brokerState,
          'set-cookie': `hermes_session_pkce=${brokerState}; Path=/__agent/hermes; HttpOnly; SameSite=Lax; Max-Age=${NATIVE_PENDING_TTL_SEC}`,
        },
      )
    }

    // 3. Hermes 账号密码登录端点（POST /auth/password-login 及便捷别名 POST /login）
    if (method === 'POST' && (subPath === '/auth/password-login' || subPath === '/login')) {
      if (!authCfg.configured) {
        return sendEncryptedJson(ctx, 503, {
          error: 'hermes_auth_not_configured',
          detail: '宿主机尚未配置 Hermes 账号密码，请先在 acdRemote 控制台或运行 hermes webapp password 设置用户名和密码。',
        })
      }
      if (checkRateLimited(rateKey)) {
        return sendEncryptedJson(ctx, 429, {
          error: 'rate_limited',
          detail: 'Too many login attempts. Try again shortly.',
        })
      }
      const body = parseJsonBody(bodyBuffer)
      if (!body) {
        return sendEncryptedJson(ctx, 400, { detail: 'Invalid JSON body' })
      }
      const provider = body.provider === undefined ? 'basic' : String(body.provider || '')
      if (provider.length > 128) {
        return sendEncryptedJson(ctx, 422, { detail: 'provider too long' })
      }
      if (provider !== 'basic') {
        return sendEncryptedJson(ctx, 404, { detail: 'Unknown provider' })
      }
      const username = typeof body.username === 'string' ? body.username : ''
      const password = typeof body.password === 'string' ? body.password : ''
      const nextRaw = typeof body.next === 'string' && body.next.startsWith('/') && !body.next.startsWith('//')
        ? body.next
        : '/'

      const session = authenticateUsernamePassword(username, password, authCfg)
      if (!session) {
        return sendEncryptedJson(ctx, 401, {
          error: 'invalid_credentials',
          detail: 'Invalid credentials',
        })
      }

      const cookies = parseCookies(reqHeaders.cookie || reqHeaders.Cookie || '')
      const brokerState = String(
        cookies.hermes_session_pkce
        || reqHeaders['x-hermes-pkce-broker']
        || reqHeaders['X-Hermes-Pkce-Broker']
        || body.broker_state
        || '',
      ).trim()
      if (brokerState) {
        gcEphemeralStores()
        const pending = nativePending.get(brokerState)
        nativePending.delete(brokerState)
        if (!pending || pending.expiresAtMs <= Date.now()) {
          return sendEncryptedJson(ctx, 400, { detail: 'Native login expired or unknown; restart sign-in.' })
        }
        const gwCode = randomBytes(24).toString('base64url')
        nativeCodes.set(gwCode, {
          codeChallenge: pending.codeChallenge,
          redirectUri: pending.redirectUri,
          session,
          expiresAtMs: Date.now() + NATIVE_CODE_TTL_SEC * 1000,
        })
        const sep = pending.redirectUri.includes('?') ? '&' : '?'
        const qs = new URLSearchParams({ code: gwCode, state: pending.clientState }).toString()
        return sendEncryptedJson(
          ctx,
          200,
          { ok: true, next: `${pending.redirectUri}${sep}${qs}` },
          { 'set-cookie': 'hermes_session_pkce=; Path=/__agent/hermes; HttpOnly; SameSite=Lax; Max-Age=0' },
        )
      }

      return sendEncryptedJson(
        ctx,
        200,
        {
          ok: true,
          next: nextRaw,
          access_token: session.access_token,
          refresh_token: session.refresh_token,
          token_type: 'Bearer',
          expires_at: session.expires_at,
          provider: 'basic',
          user_id: session.user_id,
        },
        { 'set-cookie': buildSessionSetCookies(session, authCfg.ttlSeconds) },
      )
    }

    // 4. RFC 8252 Native Token 兑换 / 刷新 / 登出
    if (method === 'POST' && subPath === '/auth/native/token') {
      const body = parseJsonBody(bodyBuffer) || {}
      const code = String(body.code || '')
      const verifier = String(body.code_verifier || '')
      gcEphemeralStores()
      const issued = nativeCodes.get(code)
      nativeCodes.delete(code)
      if (!issued || issued.expiresAtMs <= Date.now() || !verifier) {
        return sendEncryptedJson(ctx, 400, { detail: 'Invalid or expired authorization code.' })
      }
      if (!constantTimeStringEqual(issued.codeChallenge, s256Pkce(verifier))) {
        return sendEncryptedJson(ctx, 400, { detail: 'Invalid or expired authorization code.' })
      }
      const loginId = randomBytes(16).toString('base64url')
      nativeLogins.set(loginId, {
        sid: issued.session.sid,
        userId: issued.session.user_id,
        expiresAtMs: Date.now() + REFRESH_TTL_SEC * 1000,
      })
      return sendEncryptedJson(
        ctx,
        200,
        {
          access_token: issued.session.access_token,
          refresh_token: issued.session.refresh_token,
          token_type: 'Bearer',
          expires_at: issued.session.expires_at,
          provider: 'basic',
          user_id: issued.session.user_id,
        },
        { 'x-hermes-login-id': loginId },
      )
    }

    if (method === 'POST' && subPath === '/auth/native/refresh') {
      const body = parseJsonBody(bodyBuffer) || {}
      const rt = String(body.refresh_token || '')
      if (!rt) return sendEncryptedJson(ctx, 400, { detail: 'refresh_token required' })
      const refreshed = refreshFromToken(rt, authCfg)
      if (!refreshed) {
        return sendEncryptedJson(ctx, 401, {
          error: 'session_expired',
          detail: 'Refresh token expired or invalid; start a new sign-in.',
        })
      }
      const loginId = randomBytes(16).toString('base64url')
      nativeLogins.set(loginId, {
        sid: refreshed.sid,
        userId: refreshed.user_id,
        expiresAtMs: Date.now() + REFRESH_TTL_SEC * 1000,
      })
      return sendEncryptedJson(
        ctx,
        200,
        {
          access_token: refreshed.access_token,
          refresh_token: refreshed.refresh_token,
          token_type: 'Bearer',
          expires_at: refreshed.expires_at,
          provider: 'basic',
          user_id: refreshed.user_id,
        },
        { 'x-hermes-login-id': loginId },
      )
    }

    if (method === 'POST' && subPath === '/auth/native/logout') {
      const body = parseJsonBody(bodyBuffer) || {}
      let revoked = false
      const loginId = String(body.login_id || '')
      if (loginId && nativeLogins.has(loginId)) {
        const entry = nativeLogins.get(loginId)
        nativeLogins.delete(loginId)
        revoked = revokeSid(entry.sid, authCfg) || revoked
      }
      for (const tok of [body.token, body.access_token]) {
        if (typeof tok === 'string' && tok && authCfg.derivedSecret) {
          const p = unsignHermesToken(tok, authCfg.derivedSecret, 'refresh')
            || unsignHermesToken(tok, authCfg.derivedSecret, 'access')
          if (p?.sid) revoked = revokeSid(p.sid, authCfg) || revoked
        }
      }
      return sendEncryptedJson(ctx, 200, { revoked })
    }

    if (method === 'POST' && subPath === '/auth/logout') {
      const cookies = parseCookies(reqHeaders.cookie || reqHeaders.Cookie || '')
      const authHeader = String(reqHeaders.authorization || reqHeaders.Authorization || '').trim()
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : ''
      for (const tok of [cookies.hermes_session_rt, cookies.hermes_session_at, bearer]) {
        if (tok && authCfg.derivedSecret) {
          const p = unsignHermesToken(tok, authCfg.derivedSecret, 'refresh')
            || unsignHermesToken(tok, authCfg.derivedSecret, 'access')
          if (p?.sid) revokeSid(p.sid, authCfg)
        }
      }
      return sendEncryptedJson(
        ctx,
        200,
        { ok: true, logged_out: true },
        { 'set-cookie': buildClearSessionCookies() },
      )
    }

    // 5. 以下所有 Hermes 接口强制校验 Hermes 账号密码会话（Fail-Closed）
    if (!authCfg.configured) {
      return sendEncryptedJson(ctx, 503, {
        error: 'hermes_auth_not_configured',
        detail: '宿主机尚未配置 Hermes 账号密码，请先在 acdRemote 控制台或运行 hermes webapp password 配置。',
      })
    }

    const authResult = authenticateRequestHeaders(reqHeaders, authCfg, rateKey)
    if (authResult.rateLimited) {
      return sendEncryptedJson(ctx, 429, { error: 'rate_limited', detail: 'Too many login attempts.' })
    }
    if (!authResult.session) {
      return sendEncryptedJson(ctx, 401, {
        error: 'hermes_auth_required',
        detail: 'Unauthorized: Hermes username/password authentication required.',
      })
    }

    const extraAuthHeaders = authResult.rotatedCookies ? { 'set-cookie': authResult.rotatedCookies } : {}

    if (method === 'GET' && subPath === '/api/auth/me') {
      const s = authResult.session
      return sendEncryptedJson(
        ctx,
        200,
        {
          user_id: s.user_id,
          email: s.email,
          display_name: s.display_name,
          org_id: s.org_id,
          provider: 'basic',
          expires_at: s.expires_at,
        },
        extraAuthHeaders,
      )
    }

    if (method === 'POST' && subPath === '/api/auth/ws-ticket') {
      const ticket = mintBridgeWsTicket({ session: authResult.session, socket: 'gateway' })
      return sendEncryptedJson(ctx, 200, { ticket, ttl_seconds: WS_TICKET_TTL_SEC }, extraAuthHeaders)
    }

    if (method === 'POST' && subPath === '/api/webapp/socket-ticket') {
      const socketParam = String(parsedUrl.searchParams.get('socket') || '').trim()
      const profileParam = String(parsedUrl.searchParams.get('profile') || '').trim()
      const pluginParam = String(parsedUrl.searchParams.get('plugin') || '').trim()
      const body = parseJsonBody(bodyBuffer)
      if (!socketParam && Array.isArray(body?.sockets)) {
        const tickets = {}
        for (const name of body.sockets.slice(0, 16)) {
          const cleanName = String(name || '').trim()
          if (cleanName) {
            tickets[cleanName] = mintBridgeWsTicket({
              session: authResult.session,
              socket: cleanName,
              profile: profileParam,
            })
          }
        }
        return sendEncryptedJson(ctx, 200, { tickets, ttl_seconds: WS_TICKET_TTL_SEC }, extraAuthHeaders)
      }
      const ticket = mintBridgeWsTicket({
        session: authResult.session,
        socket: socketParam || 'gateway',
        profile: profileParam,
        plugin: pluginParam,
      })
      return sendEncryptedJson(ctx, 200, { ticket, ttl_seconds: WS_TICKET_TTL_SEC }, extraAuthHeaders)
    }

    // 6. 已通过 Hermes 账号密码校验：按需发现本机 Hermes 并注入本地一次性控制票据转发
    const forwardOnce = async (forceRefresh) => {
      const target = await discoverHermes({ forceRefresh, allowLaunch: true })
      if (!target?.running || !target.apiOrigin) {
        sendEncryptedJson(ctx, 503, {
          error: 'hermes_unavailable',
          message: '远端宿主机未检测到运行中的 Hermes Gateway（请确认已安装并启动 hermes gateway）',
        }, extraAuthHeaders)
        return true
      }

      const targetUrl = new URL(target.apiOrigin)
      const bodyJson = method !== 'GET' && method !== 'HEAD' ? parseJsonBody(bodyBuffer) : null
      const profileSelector = parsedUrl.searchParams.get('profile') || (typeof bodyJson?.profile === 'string' ? bodyJson.profile : '')
      const forwardHeaders = {
        accept: reqHeaders.accept || reqHeaders.Accept || 'application/json',
        'accept-encoding': 'identity',
      }
      for (const [k, v] of Object.entries(reqHeaders)) {
        const lower = k.toLowerCase()
        if (STRIP_TO_HERMES_HEADERS.has(lower) || lower.startsWith('x-forwarded-') || lower.startsWith('cf-')) continue
        forwardHeaders[k] = v
      }
      if (bodyBuffer && bodyBuffer.length > 0) {
        forwardHeaders['content-length'] = String(bodyBuffer.length)
      }

      if (target.socketPath && target.instanceId) {
        try {
          const purpose = selectNativeHttpPurpose(method, subPath)
          const nativeTicket = await mintLocalNativeTicket(target, { purpose, profileSelector })
          forwardHeaders['x-hermes-gateway-ticket'] = nativeTicket
        } catch (err) {
          if (err?.code === 'STALE_HERMES_INSTANCE' && !forceRefresh) {
            discoveryCache = null
            return false
          }
          sendEncryptedJson(ctx, 502, {
            error: 'hermes_ticket_mint_failed',
            message: String(err?.message || err),
          }, extraAuthHeaders)
          return true
        }
      } else if (target.localSessionToken) {
        forwardHeaders['x-hermes-session-token'] = target.localSessionToken
      }

      const upstreamPath = normalizeUpstreamQuery(subPath, parsedUrl.searchParams, {
        isNativeHttp: Boolean(target.socketPath && target.instanceId),
        defaultProfileName: resolveDefaultProfileName(target),
      })

      return new Promise((resolve) => {
        const upReq = http.request(
          {
            hostname: targetUrl.hostname,
            port: Number(targetUrl.port || 80),
            path: upstreamPath,
            method,
            agent: localHttpAgent,
            headers: forwardHeaders,
          },
          (upRes) => {
            const status = upRes.statusCode || 502
            if (status === 401 && !forceRefresh && target.socketPath) {
              upRes.resume()
              discoveryCache = null
              resolve(false)
              return
            }
            const outHeaders = {
              'content-type': upRes.headers['content-type'] || 'application/json; charset=utf-8',
              'cache-control': 'no-store',
              ...extraAuthHeaders,
            }
            if (upRes.headers['content-disposition']) {
              outHeaders['content-disposition'] = upRes.headers['content-disposition']
            }
            ctx.writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({ s: status, h: outHeaders })))
            let closed = false
            ctx.res?.on?.('close', () => {
              closed = true
              upRes.destroy()
            })
            upRes.on('data', (chunk) => {
              if (!closed) ctx.writeFrame(FRAME_DATA, chunk)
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
            discoveryCache = null
            resolve(false)
            return
          }
          sendEncryptedJson(ctx, 502, {
            error: 'hermes_upstream_error',
            message: String(err?.message || err),
          }, extraAuthHeaders)
          resolve(true)
        })
        if (bodyBuffer && bodyBuffer.length > 0) upReq.end(bodyBuffer)
        else upReq.end()
      })
    }

    const done = await forwardOnce(false)
    if (!done) await forwardOnce(true)
  }

  // ───────────────────────────── E2EE WebSocket 处理器 ─────────────────────────────

  function extractWsSubprotocolTicket(headers = {}) {
    const raw = String(headers['sec-websocket-protocol'] || headers['Sec-WebSocket-Protocol'] || '')
    const parts = raw.split(',').map((s) => s.trim()).filter(Boolean)
    for (const item of parts) {
      if (item.startsWith(GATEWAY_WS_TICKET_PREFIX)) {
        return { kind: 'gateway', ticket: item.slice(GATEWAY_WS_TICKET_PREFIX.length), all: parts }
      }
      if (item.startsWith(PLUGIN_WS_TICKET_PREFIX)) {
        return { kind: 'plugin', ticket: item.slice(PLUGIN_WS_TICKET_PREFIX.length), all: parts }
      }
    }
    return { kind: 'none', ticket: '', all: parts }
  }

  function authenticateWsUpgrade(parsedUrl, initHeaders = {}, authCfg) {
    if (!authCfg?.configured) return { ok: false, code: 4403, reason: 'hermes basic auth not configured' }

    const protoTicket = extractWsSubprotocolTicket(initHeaders)
    if (protoTicket.ticket) {
      const redeemed = consumeBridgeWsTicket(protoTicket.ticket, authCfg)
      if (!redeemed) return { ok: false, code: 4401, reason: 'invalid hermes ws subprotocol ticket' }
      return { ok: true, userId: redeemed.userId, redeemed }
    }

    const queryTicket = String(parsedUrl.searchParams.get('ticket') || '').trim()
    if (queryTicket) {
      const redeemed = consumeBridgeWsTicket(queryTicket, authCfg)
      if (!redeemed) return { ok: false, code: 4401, reason: 'invalid hermes ws ticket' }
      return { ok: true, userId: redeemed.userId, redeemed }
    }

    const queryToken = String(parsedUrl.searchParams.get('token') || '').trim()
    if (queryToken) {
      const session = verifyAccessToken(queryToken, authCfg)
      if (!session) return { ok: false, code: 4401, reason: 'invalid hermes ws token' }
      return { ok: true, userId: session.user_id, session }
    }

    const headerAuth = authenticateRequestHeaders(initHeaders, authCfg, 'ws-upgrade')
    if (headerAuth.session) {
      return { ok: true, userId: headerAuth.session.user_id, session: headerAuth.session }
    }

    return { ok: false, code: 4401, reason: 'hermes username/password authentication required' }
  }

  async function mintWebappLocalSocketTicket(target, socketKind, profile = '') {
    if (!target.localSessionToken) return ''
    const qs = new URLSearchParams({ socket: socketKind })
    if (profile) qs.set('profile', profile)
    return new Promise((resolve) => {
      const u = new URL(`${target.apiOrigin}/api/webapp/socket-ticket?${qs.toString()}`)
      const req = http.request(
        {
          hostname: u.hostname,
          port: Number(u.port || 80),
          path: `${u.pathname}${u.search}`,
          method: 'POST',
          headers: { 'x-hermes-session-token': target.localSessionToken },
          timeout: 3_000,
        },
        (res) => {
          const chunks = []
          res.on('data', (c) => chunks.push(c))
          res.on('end', () => {
            try {
              const json = JSON.parse(Buffer.concat(chunks).toString('utf8'))
              resolve(String(json?.ticket || ''))
            } catch {
              resolve('')
            }
          })
        },
      )
      req.on('error', () => resolve(''))
      req.on('timeout', () => { req.destroy(); resolve('') })
      req.end()
    })
  }

  function handleWs(targetPath, bridge, init = {}) {
    const parsedUrl = new URL(targetPath, 'http://hermes.agent.invalid')
    let subPath = stripHermesPrefix(parsedUrl.pathname)
    if (subPath === '/' || subPath === '/ws') subPath = '/api/ws'
    const initHeaders = init?.h && typeof init.h === 'object' ? init.h : {}

    const authCfg = loadHermesAuthConfig()
    const authVerdict = authenticateWsUpgrade(parsedUrl, initHeaders, authCfg)
    if (!authVerdict.ok) {
      bridge.sendControl({ t: 'error', code: authVerdict.code, message: authVerdict.reason })
      bridge.shutdown(authVerdict.code, authVerdict.reason)
      return { onClientMessage() {}, close() {} }
    }

    let closed = false
    let upstreamSock = null
    const pendingClientMsgs = []
    const parser = new FrameParser({ maxPayload: 64 * 1024 * 1024, expectMasked: false })

    const writeUpstream = (opcode, payload) => {
      if (closed || !upstreamSock) return
      upstreamSock.write(encodeFrame({ opcode, payload, mask: true }))
    }

    const onUpstreamData = (chunk) => {
      if (closed) return
      let frames
      try {
        frames = parser.push(chunk)
      } catch (err) {
        bridge.sendControl({ t: 'error', message: `hermes ws parse: ${String(err?.message || err)}` })
        bridge.shutdown(1002, 'hermes parse error')
        return
      }
      for (const msg of frames) {
        if (msg.opcode === OPCODE.PING) {
          writeUpstream(OPCODE.PONG, msg.payload)
          continue
        }
        if (msg.opcode === OPCODE.PONG) continue
        if (msg.opcode === OPCODE.CLOSE) {
          let closeCode = 1000
          let closeReason = 'hermes closed'
          if (msg.payload && msg.payload.length >= 2) {
            closeCode = msg.payload.readUInt16BE(0)
            if (msg.payload.length > 2) {
              closeReason = msg.payload.subarray(2).toString('utf8') || closeReason
            }
          }
          bridge.sendControl({ t: 'close', code: closeCode, reason: closeReason })
          bridge.shutdown(closeCode, closeReason)
          return
        }
        bridge.sendData(msg.opcode === OPCODE.TEXT ? 0x01 : 0x02, msg.payload)
      }
    }

    const cleanup = () => {
      if (closed) return
      closed = true
      if (upstreamSock) {
        try { upstreamSock.destroy() } catch {}
        upstreamSock = null
      }
    }

    const connectUpstream = async (forceRefresh) => {
      const target = await discoverHermes({ forceRefresh, allowLaunch: true })
      if (!target?.running || !target.apiOrigin) {
        throw new Error('宿主机未运行 Hermes Gateway')
      }
      const apiUrl = new URL(target.apiOrigin)
      const host = apiUrl.hostname
      const port = Number(apiUrl.port || 80)

      const forwardParams = new URLSearchParams(parsedUrl.searchParams)
      forwardParams.delete('ticket')
      forwardParams.delete('token')
      forwardParams.delete('relay_ticket')
      const profileSelector = forwardParams.get('profile') || ''

      let subprotocols = []
      const extraHeaders = {}
      const isInteractiveWs = subPath === '/api/ws'
        || subPath === '/api/audio/speak-stream'
        || subPath === '/api/audio/transcribe-stream'
      const isPluginWs = subPath.startsWith('/api/plugins/')

      if (target.socketPath && target.instanceId && isInteractiveWs) {
        const localTicket = await mintLocalNativeTicket(target, {
          purpose: 'interactive',
          profileSelector: subPath === '/api/ws' ? '' : profileSelector,
        })
        subprotocols = [
          target.wsProtocol || GATEWAY_WS_PROTOCOL,
          `${target.ticketProtocolPrefix || GATEWAY_WS_TICKET_PREFIX}${localTicket}`,
        ]
      } else if (target.socketPath && target.instanceId && isPluginWs) {
        const localTicket = await mintLocalNativeTicket(target, {
          purpose: 'native-http',
          profileSelector,
        })
        extraHeaders['X-Hermes-Gateway-Ticket'] = localTicket
        subprotocols = [PLUGIN_WS_PROTOCOL]
      } else if (target.localSessionToken) {
        const sockKind = subPath === '/api/host-terminal' ? 'host-terminal'
          : subPath === '/api/pty' ? 'pty'
            : subPath === '/api/console' ? 'console'
              : 'gateway'
        const localSockTicket = await mintWebappLocalSocketTicket(target, sockKind, profileSelector)
        if (localSockTicket) forwardParams.set('ticket', localSockTicket)
        else forwardParams.set('token', target.localSessionToken)
      }

      const qs = forwardParams.toString()
      const wsPath = qs ? `${subPath}?${qs}` : subPath
      return connectLocalHermesWs({ host, port, wsPath, subprotocols, headers: extraHeaders })
    }

    ;(async () => {
      let conn
      try {
        conn = await connectUpstream(false)
      } catch (firstErr) {
        discoveryCache = null
        try {
          conn = await connectUpstream(true)
        } catch (retryErr) {
          if (!closed) {
            const msg = String(retryErr?.message || firstErr?.message || retryErr)
            logger.warn?.('[hermes-bridge] ws connect failed:', msg)
            bridge.sendControl({ t: 'error', message: msg })
            bridge.shutdown(1011, 'hermes connect failed')
          }
          return
        }
      }
      if (closed) {
        try { conn.socket.destroy() } catch {}
        return
      }
      upstreamSock = conn.socket
      conn.socket.on('data', onUpstreamData)
      conn.socket.on('close', () => {
        if (!closed) {
          bridge.sendControl({ t: 'close', code: 1000, reason: 'hermes disconnected' })
          bridge.shutdown(1000, 'hermes disconnected')
        }
      })
      conn.socket.on('error', (err) => {
        if (!closed) {
          bridge.sendControl({ t: 'error', message: String(err?.message || err) })
          bridge.shutdown(1011, 'hermes ws error')
        }
      })
      if (conn.leftover && conn.leftover.length > 0) onUpstreamData(conn.leftover)
      for (const item of pendingClientMsgs.splice(0)) {
        writeUpstream(item.opcode === 0x01 ? OPCODE.TEXT : OPCODE.BINARY, item.payload)
      }
    })()

    return {
      onClientMessage(opcode, payload) {
        if (closed) return
        if (!upstreamSock) {
          pendingClientMsgs.push({ opcode, payload })
          return
        }
        writeUpstream(opcode === 0x01 ? OPCODE.TEXT : OPCODE.BINARY, payload)
      },
      close: cleanup,
    }
  }

  function isHermesPath(rawPath) {
    return typeof rawPath === 'string' && (rawPath === HERMES_AGENT_PREFIX || rawPath.startsWith(`${HERMES_AGENT_PREFIX}/`))
  }

  function setBasicAuthCredentials({ username, password }) {
    const home = resolveEffectiveHermesHome()
    const result = writeHermesBasicAuthConfig({ hermesHome: home, username, password })
    credCacheKey = ''
    credCacheVal = null
    basicHeaderCache.clear()
    wsTickets.clear()
    return {
      ok: true,
      hermesHome: home,
      username: result.username,
      authConfigured: true,
    }
  }

  function close() {
    try { localHttpAgent.destroy() } catch {}
    wsTickets.clear()
    nativePending.clear()
    nativeCodes.clear()
  }

  return {
    isHermesPath,
    handleHttp,
    handleWs,
    discoverHermes,
    probeHermesStatus,
    loadHermesAuthConfig,
    setBasicAuthCredentials,
    close,
  }
}
