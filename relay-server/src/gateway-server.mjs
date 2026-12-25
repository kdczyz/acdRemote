#!/usr/bin/env node
/**
 * DSH Self-Hosted Gateway Hub — Cloudflare Workers (`gateway-worker.js`) 的原生 Node.js 复刻实现
 *
 * 100% 协议兼容 `gateway-worker.js` + `gateway-agent.mjs`：
 *   1. 按 hostId 独立隔离每个主机的房间状态、密钥哈希（0600 落盘持久化）、活跃双泳道与客户端会话；
 *   2. `/agent/<hostId>` 强制 `X-Agent-Secret` 鉴权（SHA-256 + timingSafeEqual），支持 `rt` / `bulk` 双泳道热备；
 *   3. 零 Base64 二进制帧协议（`[0x44][type][u16 metaLen][metaUTF8][rawBytes]`）+ v1 JSON 兼容；
 *   4. 流式 HTTP/SSE 分块透传（零缓冲、原样保留多条 `Set-Cookie` 与 `content-encoding`）+ 全双工 WebSocket 桥；
 *   5. 兼容泛域名（`https://<hostId>.<domain>`）与路径前缀（`https://quaybot.cc.cd/<hostId>/...` + 路由 Cookie）；
 *   6. 支持严格零知识模式边缘拦截（`X-DSH-E2E-Mode: strict` / `agent-policy`）。
 */

import http from 'node:http'
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { acceptKey, WebSocketConnection } from './ws.mjs'
import { HubAccountStore, RESERVED_SLUGS, VALID_AGENT_TYPES } from './hub-accounts.mjs'
import { sendVerificationEmail } from './hub-smtp.mjs'
import { renderAdminPage } from './hub-pages.mjs'
import { renderPluginAuthError, renderPluginAuthPage } from './hub-auth-page.mjs'

const RESERVED_SEGMENTS = RESERVED_SLUGS

const HOST_ID_RE = /^[a-zA-Z0-9_-]{2,64}(?:\/remote[0-9]{1,3})?$/
const DEVICE_SEGMENT_RE = /^remote[0-9]{1,3}$/
const HOST_COOKIE_NAME = 'dsh-auth-gw-host'
const LEGACY_HOST_COOKIE_NAME = 'dsh_gw_host'
const ADMIN_COOKIE_NAME = 'dsh_hub_admin'
const USER_COOKIE_NAME = 'dsh_hub_user'
const REQ_CHUNK_BYTES = 128 * 1024
const FIRST_BYTE_TIMEOUT_MS = 90_000
const STREAM_IDLE_TIMEOUT_MS = 180_000
const MAX_REQ_BODY_BYTES = 100 * 1024 * 1024
const RT_E2E_MAX_REQ_BYTES = 16 * 1024
// 流式上传的应用层信用窗口：限制网关与 Agent 间单请求最多约 1MiB 未确认负载。
const UPLOAD_CREDIT_WINDOW_BYTES = 1024 * 1024
const LATENCY_RATE_CAPACITY = 20
const LATENCY_RATE_REFILL_PER_SEC = 1
const LATENCY_RATE_TTL_MS = 10 * 60_000
const AGENT_PING_IDLE_MS = 15_000
const AGENT_DEAD_RT_MS = 65_000
const AGENT_DEAD_BULK_MS = 110_000
const CLIENT_PING_IDLE_MS = 25_000
const MEDIA_CLIENT_HIGH_WATER = 512 * 1024
const MEDIA_CLIENT_LOW_WATER = 128 * 1024
const MEDIA_CLIENT_HARD_LIMIT = 8 * 1024 * 1024
const MEDIA_HARD_LIMIT_GRACE_MS = 5_000
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])

const BIN_MAGIC = 0x44 // 'D'
const BIN_TYPE = {
  REQ: 0x01,
  REQ_CHUNK: 0x02,
  RES: 0x11,
  RES_CHUNK: 0x12,
  WS_BIN: 0x21,
}

export function encodeBinFrame(type, meta, payloadBytes) {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8')
  const body = payloadBytes && payloadBytes.length > 0
    ? (Buffer.isBuffer(payloadBytes) ? payloadBytes : Buffer.from(payloadBytes))
    : null
  const totalLen = 4 + metaBuf.length + (body ? body.length : 0)
  const out = Buffer.allocUnsafe(totalLen)
  out[0] = BIN_MAGIC
  out[1] = type
  out[2] = (metaBuf.length >> 8) & 0xff
  out[3] = metaBuf.length & 0xff
  metaBuf.copy(out, 4)
  if (body) body.copy(out, 4 + metaBuf.length)
  return out
}

export function decodeBinFrame(raw) {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw)
  if (buf.length < 4 || buf[0] !== BIN_MAGIC) return null
  const type = buf[1]
  const metaLen = (buf[2] << 8) | buf[3]
  if (buf.length < 4 + metaLen) return null
  let meta
  try {
    meta = JSON.parse(buf.subarray(4, 4 + metaLen).toString('utf8'))
  } catch {
    return null
  }
  const payload = buf.subarray(4 + metaLen)
  return { type, meta, payload }
}

function sha256Hex(text) {
  return createHash('sha256').update(String(text)).digest('hex')
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
}

function isValidHostId(raw) {
  if (typeof raw !== 'string') return false
  if (!HOST_ID_RE.test(raw)) return false
  const parts = raw.toLowerCase().split('/')
  if (parts.some((part) => RESERVED_SEGMENTS.has(part))) return false
  return true
}

function hostIdFromSubdomain(hostname) {
  if (!hostname || hostname.endsWith('.workers.dev')) return null
  const clean = hostname.split(':')[0]
  if (/^\d+\.\d+\.\d+\.\d+$/.test(clean) || clean === 'localhost') return null
  const firstLabel = clean.split('.')[0] || ''
  return /^h[0-9a-f]{12,63}$/i.test(firstLabel) ? firstLabel : null
}

function parseCookies(header) {
  const out = {}
  if (typeof header !== 'string' || !header) return out
  for (const seg of header.split(';')) {
    const idx = seg.indexOf('=')
    if (idx <= 0) continue
    const k = seg.slice(0, idx).trim()
    const v = seg.slice(idx + 1).trim()
    if (k && !(k in out)) out[k] = v
  }
  return out
}

/**
 * 解析入站主机：支持 `/<hostId>` 与多设备路径 `/<account>/remoteN`。
 * resolveHostId 可选：把请求里的路径 / 旧版别名解析成账号库中的规范 hostId（如 `1206047395/remote1`）。
 */
export function resolveInboundHost(req, url, { resolveHostId = null } = {}) {
  const canonical = (candidate) => {
    if (typeof resolveHostId === 'function') {
      const resolved = resolveHostId(candidate)
      if (resolved) return resolved
    }
    return isValidHostId(candidate) ? candidate : ''
  }

  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
  const subHost = hostIdFromSubdomain(hostHeader)
  if (subHost) {
    return { hostId: canonical(subHost) || subHost, stripPrefix: '', setHostCookie: false }
  }

  const segs = url.pathname.split('/')
  const firstSeg = segs[1] || ''
  const secondSeg = segs[2] || ''
  if (isValidHostId(firstSeg)) {
    // 多设备路径：/<account>/remoteN（只认 remoteN，避免与业务路径冲突）
    if (DEVICE_SEGMENT_RE.test(secondSeg)) {
      const composite = `${firstSeg}/${secondSeg}`
      const resolvedComposite = canonical(composite)
      if (resolvedComposite) {
        return {
          hostId: resolvedComposite,
          stripPrefix: `/${firstSeg}/${secondSeg}`,
          setHostCookie: true,
        }
      }
    }
    return {
      hostId: canonical(firstSeg) || firstSeg,
      stripPrefix: `/${firstSeg}`,
      setHostCookie: true,
    }
  }

  const queryHost = url.searchParams.get('__host') || url.searchParams.get('host') || ''
  if (isValidHostId(queryHost)) {
    return { hostId: canonical(queryHost) || queryHost, stripPrefix: '', setHostCookie: true }
  }

  const headerHost = String(req.headers['x-dsh-host'] || '')
  if (isValidHostId(headerHost)) {
    return { hostId: canonical(headerHost) || headerHost, stripPrefix: '', setHostCookie: true }
  }

  const cookies = parseCookies(req.headers.cookie || '')
  const cookieHost = cookies[HOST_COOKIE_NAME] || cookies[LEGACY_HOST_COOKIE_NAME] || ''
  if (isValidHostId(cookieHost)) {
    return { hostId: canonical(cookieHost) || cookieHost, stripPrefix: '', setHostCookie: false }
  }

  return null
}

function sanitizeCloseCode(code) {
  const n = Number(code)
  if (!Number.isInteger(n)) return 1000
  if (n === 1000) return 1000
  if (n >= 3000 && n <= 4999) return n
  if (n >= 1001 && n <= 1014 && n !== 1004 && n !== 1005 && n !== 1006) return n
  return 1000
}

function normalizeAgentLane(raw) {
  const v = String(raw || '').trim().toLowerCase()
  if (v === 'rt' || v === 'media' || v === 'bulk') return v
  return 'default'
}

function normalizeAgentType(raw) {
  const v = String(raw || '').trim().toLowerCase()
  return VALID_AGENT_TYPES.has(v) ? v : ''
}

export function isMediaWsRequest(headers = {}, pathname = '') {
  const laneHint = String(headers?.['x-dsh-lane'] || '').trim().toLowerCase()
  if (laneHint === 'media') return true
  const p = String(pathname || '')
  return (
    p.startsWith('/botmode/api/host-screen/ws')
    || p.startsWith('/botmode/api/screen/ws')
    || p.startsWith('/ws/screens/')
  )
}

function isPrivateLanIp(raw) {
  const ip = String(raw || '').trim().toLowerCase()
  if (!ip) return false
  // IPv4 RFC1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (m) {
    const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4])
    if ([a, b, c, d].some((n) => n < 0 || n > 255)) return false
    if (a === 10) return true
    if (a === 172 && b >= 16 && b <= 31) return true
    if (a === 192 && b === 168) return true
    return false
  }
  // IPv6 ULA: fc00::/7 (fc/fd)
  if (ip.includes(':') && (ip.startsWith('fc') || ip.startsWith('fd')) && /^[0-9a-f:]+$/.test(ip)) {
    return true
  }
  return false
}

export function sanitizeLanEndpoints(raw) {
  if (!Array.isArray(raw)) return []
  const out = []
  for (const item of raw) {
    if (out.length >= 8) break
    if (!item || typeof item !== 'object') continue
    const ip = String(item.ip || '').trim()
    if (!isPrivateLanIp(ip)) continue
    const port = Number(item.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) continue
    const proto = String(item.proto || 'http').trim().toLowerCase()
    if (proto !== 'http' && proto !== 'https') continue
    const cidr = String(item.cidr || '').trim().slice(0, 48)
    const iface = String(item.iface || '').trim().slice(0, 32)
    const family = ip.includes(':') ? 6 : 4
    out.push({ ip, port, proto, family, ...(cidr ? { cidr } : {}), ...(iface ? { iface } : {}) })
  }
  return out
}

function isRealtimeControlPath(pathname) {
  return (
    pathname === '/__dsh/health'
    || pathname === '/__dsh/handshake'
    || pathname === '/__dsh/bind'
    || pathname === '/__dsh/pair'
    || pathname === '/__dsh/challenge'
    || pathname === '/__dsh/v3/pair'
    || pathname === '/__dsh/v3/challenge'
    || pathname === '/__dsh/v3/bind'
  )
}

const STRICT_EDGE_HTTP_WHITELIST = new Map([
  ['/__dsh/health', new Set(['GET', 'HEAD', 'OPTIONS'])],
  // v2 端到端握手入口：只交换临时公钥，不含任何明文凭据，严格模式下必须放行
  ['/__dsh/handshake', new Set(['GET', 'HEAD', 'POST', 'OPTIONS'])],
  // v2 设备绑定 / 配对 / 挑战：与 v3 等价，只走端到端密文，不含明文口令
  ['/__dsh/pair', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/challenge', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/bind', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/pair', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/challenge', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/bind', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/e2e', new Set(['POST', 'OPTIONS'])],
])

function hasForbiddenSecretQuery(url) {
  for (const key of url.searchParams.keys()) {
    const lower = key.toLowerCase()
    if (lower === 'token' || lower === 'password' || lower === 'secret' || lower === 'auth') {
      return true
    }
  }
  return false
}

function isStrictBlockedHttpPath(pathname, url, req = null, { blindRelayOnly = false } = {}) {
  const raw = String(pathname || '/')
  if (raw.includes('\0') || /(^|\/)\.\.(\/|$)/.test(raw)) return true
  if (hasForbiddenSecretQuery(url)) return true
  const method = String(req?.method || 'GET').toUpperCase()

  // 纯盲中转：不透传任何明文前端，只放行 E2EE 端点
  if (blindRelayOnly) {
    const allowedMethods = STRICT_EDGE_HTTP_WHITELIST.get(raw)
    if (allowedMethods) return !allowedMethods.has(method)
    return true
  }

  // 严格零知识：与宿主机保持一致——只挡明文业务接口与带口令的 connect，
  // 放行 HTML / 静态资源，让浏览器拿到宿主机自己的零知识解锁页（E2EE v2 前端壳）。
  if (raw === '/__dsh/connect' || raw.startsWith('/__dsh/connect/')) return true
  if (raw === '/api' || raw.startsWith('/api/')) return true
  if (raw === '/botmode/api' || raw.startsWith('/botmode/api/')) return true
  if (raw === '/gw' || raw.startsWith('/gw/')) return true
  // 控制面接口不允许走设备通道
  if (raw.startsWith('/__dsh/e2e') && method !== 'POST' && method !== 'OPTIONS') return true
  return false
}

function parseOriginList(raw) {
  if (!raw) return []
  const arr = Array.isArray(raw) ? raw : String(raw).split(',')
  const out = []
  for (const item of arr) {
    const s = String(item || '').trim()
    if (!s) continue
    try {
      const u = new URL(s)
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        out.push(u.origin)
      }
    } catch {}
  }
  return [...new Set(out)]
}

function resolveCorsOrigin(req, allowedOrigins = []) {
  if (!allowedOrigins || allowedOrigins.length === 0) return ''
  const origin = String(req.headers.origin || '').trim()
  if (!origin) return ''
  return allowedOrigins.includes(origin) ? origin : ''
}

function isHttpsRequest(req) {
  const xfProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase()
  if (xfProto === 'https') return true
  return Boolean(req.socket?.encrypted)
}

function scrubForwardHeaders(req) {
  const out = {}
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (lower.startsWith('x-dsh-internal-') || lower === 'x-agent-secret') continue
    out[lower] = Array.isArray(v) ? v.join(', ') : String(v)
  }
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '')
  if (host) out['x-forwarded-host'] = host
  out['x-forwarded-proto'] = isHttpsRequest(req) ? 'https' : 'http'
  return out
}

function normalizeRemoteAddr(addr) {
  const remote = String(addr || '').trim()
  return remote.startsWith('::ffff:') ? remote.slice(7) : remote
}

function extractClientIp(req, trustedProxySet = null) {
  const peerIp = normalizeRemoteAddr(req.socket?.remoteAddress || '')
  // 仅当直连来源属于可信反向代理（如本机 Nginx 127.0.0.1 / ::1）时，才信任 X-Real-IP / X-Forwarded-For
  const trustProxyHeaders = !trustedProxySet
    ? (peerIp === '127.0.0.1' || peerIp === '::1')
    : trustedProxySet.has(peerIp)
  if (trustProxyHeaders) {
    const realIp = String(req.headers['x-real-ip'] || '').trim()
    if (realIp) return normalizeRemoteAddr(realIp)
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()
    if (xff) return normalizeRemoteAddr(xff)
  }
  return peerIp
}

function requestOrigin(req) {
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').trim()
  if (!host) return ''
  return `${isHttpsRequest(req) ? 'https' : 'http'}://${host}`
}

function sendJson(res, status, obj, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded) return
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    ...extraHeaders,
  })
  res.end(body)
}

function sendHtml(res, status, html, extraHeaders = {}) {
  if (res.headersSent || res.writableEnded) return
  const body = Buffer.from(String(html || ''), 'utf8')
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    ...extraHeaders,
  })
  res.end(body)
}

/**
 * GitHub OAuth：用授权 code 换取 access_token，再拉取用户身份与已验证主邮箱。
 * 仅用于恢复 App 的 GitHub 授权登录回调链路（bot-only 网关不提供任何网页登录页面）。
 */
async function exchangeGitHubProfile(code, callback, { clientId, clientSecret, fetcher }) {
  const doFetch = typeof fetcher === 'function' ? fetcher : fetch
  const tokenRes = await doFetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/json' },
    body: JSON.stringify({ client_id: clientId, client_secret: clientSecret, code, redirect_uri: callback }),
  })
  const tokenJson = await tokenRes.json().catch(() => ({}))
  const accessToken = tokenJson?.access_token
  if (!accessToken) return { ok: false, error: 'github_token_exchange_failed' }
  const headers = {
    accept: 'application/vnd.github+json',
    authorization: `Bearer ${accessToken}`,
    'user-agent': 'QuayRemote',
  }
  const userRes = await doFetch('https://api.github.com/user', { headers })
  const user = await userRes.json().catch(() => ({}))
  if (!user || !Number.isFinite(Number(user.id))) return { ok: false, error: 'github_profile_failed' }
  let email = String(user.email || '').trim()
  let verifiedEmail = ''
  try {
    const emailsRes = await doFetch('https://api.github.com/user/emails', { headers })
    const emails = await emailsRes.json().catch(() => [])
    const primary = Array.isArray(emails)
      ? emails.find((e) => e?.primary && e?.verified) || emails.find((e) => e?.verified)
      : null
    verifiedEmail = String(primary?.email || '').trim()
  } catch {
    verifiedEmail = ''
  }
  // 能拿到 GitHub 已验证主邮箱时优先使用它，避免公开邮箱未验证导致账号归属误判。
  if (verifiedEmail) email = verifiedEmail
  return {
    ok: true,
    profile: {
      id: Number(user.id),
      login: String(user.login || ''),
      name: String(user.name || ''),
      avatar_url: String(user.avatar_url || ''),
      email,
      verifiedEmail,
    },
  }
}

function acceptUpgradeWithExtraHeaders(req, socket, head, { maxPayload = 64 * 1024 * 1024, extraHeaders = [] } = {}) {
  const key = req.headers['sec-websocket-key']
  if (!key || String(req.headers.upgrade ?? '').toLowerCase() !== 'websocket') {
    socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
    return null
  }
  const protocol = String(req.headers['sec-websocket-protocol'] ?? '')
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
  const lines = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey(String(key))}`,
  ]
  if (protocol.length > 0) lines.push(`Sec-WebSocket-Protocol: ${protocol[0]}`)
  for (const h of extraHeaders) lines.push(h)
  socket.write(`${lines.join('\r\n')}\r\n\r\n`)
  return new WebSocketConnection(socket, { role: 'server', maxPayload, leftover: head })
}

function applyResponseHeaders(res, rawHeaders, { hostId, setHostCookie, isHttps, forceNoStore = false, corsOrigin = '' }) {
  const setCookies = []
  if (rawHeaders && typeof rawHeaders === 'object') {
    for (const [key, value] of Object.entries(rawHeaders)) {
      if (value === undefined || value === null) continue
      const lower = key.toLowerCase()
      if (lower === 'transfer-encoding' || lower === 'connection' || lower === 'keep-alive') continue
      if (corsOrigin && (lower === 'access-control-allow-origin' || lower === 'access-control-allow-credentials')) continue
      if (lower === 'set-cookie') {
        if (Array.isArray(value)) {
          for (const item of value) {
            if (item !== undefined && item !== null) setCookies.push(String(item))
          }
        } else {
          setCookies.push(String(value))
        }
        continue
      }
      if (Array.isArray(value)) {
        res.setHeader(key, value.map(String))
      } else {
        res.setHeader(key, String(value))
      }
    }
  }
  if (forceNoStore) {
    res.setHeader('cache-control', 'no-store')
  }
  if (corsOrigin) {
    res.setHeader('access-control-allow-origin', corsOrigin)
    res.setHeader('vary', 'Origin')
  }
  if (setHostCookie && hostId) {
    const secureAttr = isHttps ? '; Secure' : ''
    setCookies.push(`${HOST_COOKIE_NAME}=${hostId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`)
  }
  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies)
  }
}

function readRequestBody(req, maxBytes = MAX_REQ_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    req.on('data', (chunk) => {
      total += chunk.length
      if (total > maxBytes) {
        reject(new Error('request_body_too_large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(chunks.length > 0 ? Buffer.concat(chunks) : null))
    req.on('error', reject)
  })
}

async function readJsonBody(req, maxBytes = 64 * 1024) {
  const buf = await readRequestBody(req, maxBytes)
  if (!buf || buf.length === 0) return {}
  try {
    const parsed = JSON.parse(buf.toString('utf8'))
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    throw new Error('invalid_json')
  }
}

/** 持久化 hostId → secretHash 存储（对标 Cloudflare DO storage，重启不丢）。 */
class HostSecretStore {
  constructor(filePath) {
    this.filePath = filePath
    this.records = new Map()
    this.#load()
  }

  #load() {
    if (!this.filePath || !existsSync(this.filePath)) return
    try {
      const parsed = JSON.parse(readFileSync(this.filePath, 'utf8'))
      if (parsed && typeof parsed === 'object') {
        for (const [hostId, rec] of Object.entries(parsed)) {
          if (rec && typeof rec.secretHash === 'string') {
            this.records.set(hostId, rec)
          }
        }
      }
    } catch {}
  }

  #save() {
    if (!this.filePath) return
    try {
      mkdirSync(dirname(this.filePath), { recursive: true })
      const obj = {}
      for (const [k, v] of this.records.entries()) obj[k] = v
      const tmp = `${this.filePath}.tmp-${process.pid}-${Date.now()}`
      writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode: 0o600 })
      renameSync(tmp, this.filePath)
    } catch {}
  }

  verifyOrBind(hostId, secret) {
    const incomingHash = sha256Hex(secret)
    const existing = this.records.get(hostId)
    if (!existing) {
      this.records.set(hostId, { secretHash: incomingHash, boundAt: Date.now() })
      this.#save()
      return true
    }
    return safeEqualHex(existing.secretHash, incomingHash)
  }
}

/** 单个 hostId 的隔离房间（对标 Cloudflare Durable Object DshHub）。 */
class HostRoom {
  constructor(hostId, logger, accountStore = null, { blindRelayOnly = false, trustedProxySet = null, corsAllowedOrigins = [] } = {}) {
    this.hostId = hostId
    this.logger = logger
    this.accountStore = accountStore
    this.blindRelayOnly = Boolean(blindRelayOnly)
    this.trustedProxySet = trustedProxySet
    this.corsAllowedOrigins = corsAllowedOrigins
    /** @type {Map<string, Set<{ ws: WebSocketConnection, lane: string, protoVer: number, e2eMode: string, ip: string, connectedAt: number }>>} */
    this.agentsByLane = new Map([
      ['rt', new Set()],
      ['media', new Set()],
      ['bulk', new Set()],
      ['default', new Set()],
    ])
    this.allAgents = new Set()
    this.pending = new Map() // reqId -> pending http entry
    this.clients = new Map() // bridgeId -> { ws, lane, ip, connectedAt, bytesUp, bytesDown }
    this.onlineSince = 0
    this.lastHostIp = ''
  }

  addAgent(ws, { lane, protoVer, e2eMode, capabilities = [], agentType = '', ip = '' }) {
    const now = Date.now()
    const wasOffline = this.allAgents.size === 0
    const record = {
      ws, lane, protoVer, e2eMode,
      capabilities: new Set(Array.isArray(capabilities) ? capabilities.map(String) : []),
      agentType: normalizeAgentType(agentType),
      ip: String(ip || ''), connectedAt: now, lastActivityAt: now,
    }
    // 按泳道踢除旧僵尸连接：rt 与 bulk 双泳道并存互不干扰
    if (lane === 'default') {
      for (const old of [...this.allAgents]) {
        try { old.ws.close(4000, 'replaced') } catch {}
      }
    } else {
      for (const old of [...this.agentsByLane.get(lane), ...this.agentsByLane.get('default')]) {
        try { old.ws.close(4000, 'replaced') } catch {}
      }
    }

    this.agentsByLane.get(lane).add(record)
    this.allAgents.add(record)
    if (wasOffline || !this.onlineSince) {
      this.onlineSince = now
    }
    if (record.ip) this.lastHostIp = record.ip
    this.accountStore?.recordAgentConnect?.(this.hostId, {
      ip: record.ip,
      lane,
      firstOnline: wasOffline,
    })

    ws.on('pong', () => { record.lastActivityAt = Date.now() })
    ws.on('ping', () => { record.lastActivityAt = Date.now() })
    ws.on('message', (payload, isText) => {
      record.lastActivityAt = Date.now()
      if (isText) {
        const text = payload.toString('utf8')
        if (text === 'ping') {
          ws.sendText('pong')
          return
        }
        this.#onAgentText(record, text)
      } else {
        this.#onAgentBinary(record, payload)
      }
    })

    const handleDisconnect = () => {
      if (!this.allAgents.has(record)) return
      this.agentsByLane.get(lane).delete(record)
      this.allAgents.delete(record)
      this.#onAgentClosed(record)
    }

    ws.on('close', (code, reason) => {
      this.logger?.warn?.(`dsh-gateway-hub: agent closed host=${this.hostId} lane=${lane} code=${code} reason=${reason || ''}`)
      handleDisconnect()
    })

    ws.on('error', (err) => {
      this.logger?.warn?.(`dsh-gateway-hub: agent error host=${this.hostId} lane=${lane} err=${String(err?.message || err)}`)
      handleDisconnect()
    })

    return record
  }

  getStatsSnapshot(now = Date.now()) {
    const online = this.allAgents.size > 0
    const hostIps = new Set()
    let agentType = ''
    for (const a of this.allAgents) {
      if (a.ip) hostIps.add(a.ip)
      if (!agentType && a.agentType) agentType = a.agentType
    }
    const clientIps = new Set()
    for (const c of this.clients.values()) {
      if (c.ip) clientIps.add(c.ip)
    }
    return {
      online,
      agentConns: this.allAgents.size,
      agentType,
      hostDeviceCount: online ? Math.max(1, hostIps.size) : 0,
      clientDeviceCount: this.clients.size,
      activeHostIps: [...hostIps],
      activeClientIps: [...clientIps],
      onlineSince: online ? this.onlineSince : 0,
      liveOnlineMs: online && this.onlineSince ? Math.max(0, now - this.onlineSince) : 0,
    }
  }

  kickAll(reason = 'kicked by admin') {
    for (const a of [...this.allAgents]) {
      try { a.ws.close(4003, reason) } catch {}
    }
    for (const c of [...this.clients.values()]) {
      try { c.ws.close(4003, reason) } catch {}
    }
  }

  pickAgent(preferredLane = null) {
    const bestOf = (lane) => {
      const set = this.agentsByLane.get(lane)
      if (!set || set.size === 0) return null
      let best = null
      for (const item of set) {
        if (!item.ws || item.ws.closed) continue
        if (!best || item.ws.bufferedAmount <= best.ws.bufferedAmount) best = item
      }
      return best
    }
    if (preferredLane === 'media') {
      return bestOf('media') || bestOf('default') || bestOf('rt') || bestOf('bulk')
    }
    if (preferredLane === 'rt') {
      return bestOf('rt') || bestOf('default') || bestOf('bulk')
    }
    if (preferredLane === 'bulk') {
      return bestOf('bulk') || bestOf('default') || bestOf('rt')
    }
    return bestOf('rt') || bestOf('default') || bestOf('bulk')
  }

  /** 服务端周期保活与僵尸连接回收：防止 NAT 静默断流及半开连接长期阻塞用户请求。 */
  sweepLiveness(now = Date.now()) {
    for (const record of [...this.allAgents]) {
      if (!record.ws || record.ws.closed) continue
      const idleMs = now - (record.lastActivityAt || record.connectedAt || now)
      const deadLimit = record.lane === 'bulk' ? AGENT_DEAD_BULK_MS : AGENT_DEAD_RT_MS
      if (idleMs > deadLimit) {
        this.logger?.warn?.(`dsh-gateway-hub: evicting stale agent host=${this.hostId} lane=${record.lane} idleMs=${idleMs}`)
        try { record.ws.close(4001, 'agent heartbeat timeout') } catch {}
        continue
      }
      if (idleMs >= AGENT_PING_IDLE_MS && record.ws.bufferedAmount < 64 * 1024) {
        try { record.ws.ping() } catch {}
      }
    }
    for (const client of [...this.clients.values()]) {
      if (!client.ws || client.ws.closed) continue
      const idleMs = now - (client.lastActivityAt || client.connectedAt || now)
      if (idleMs >= CLIENT_PING_IDLE_MS && client.ws.bufferedAmount < 64 * 1024) {
        try { client.ws.ping() } catch {}
      }
    }
  }

  isStrictE2e() {
    for (const a of this.allAgents) {
      if (a.e2eMode === 'strict') return true
    }
    return false
  }

  async handleHttp(req, res, url, { upstreamPath, setHostCookie }) {
    const corsOrigin = resolveCorsOrigin(req, this.corsAllowedOrigins)
    const corsHeaders = corsOrigin ? { 'access-control-allow-origin': corsOrigin, vary: 'Origin' } : {}

    // 独立静态前端域的 CORS 预检（支持静态壳与中转服务器彻底分离，避免中转下发 HTML/JS）
    if (req.method === 'OPTIONS' && corsOrigin && upstreamPath.startsWith('/__dsh/')) {
      res.writeHead(204, {
        'access-control-allow-origin': corsOrigin,
        'access-control-allow-methods': 'GET, POST, OPTIONS',
        'access-control-allow-headers': 'Content-Type, X-DSH-E2E-Sid, X-DSH-Host',
        'access-control-max-age': '86400',
        vary: 'Origin',
      })
      res.end()
      return
    }

    const strictEnforced = this.blindRelayOnly || this.isStrictE2e()
    if (strictEnforced && isStrictBlockedHttpPath(upstreamPath, url, req, { blindRelayOnly: this.blindRelayOnly })) {
      return sendJson(res, 403, {
        error: 'e2e_strict_required',
        hostId: this.hostId,
        hint: this.blindRelayOnly
          ? '纯盲中转模式已开启，仅允许 E2EE v3 密文通道，不透传任何明文接口或前端页面'
          : '严格零知识模式已开启，明文业务路径已被边缘拦截；请使用 /__dsh/e2e 密文通道',
      }, corsHeaders)
    }

    const hasBody = !['GET', 'HEAD'].includes(req.method)
    const clientSaysStream = String(req.headers['content-length'] || '') === ''
    const declaredLen = Number(req.headers['content-length'] || 0) || 0
    // 先选出真实承载连接，避免给 v1 Agent 发它不支持的 req-start/REQ_CHUNK 二进制流协议。
    // 对 chunked/未知长度 E2E 小包保留 rt 路由；已知大包落 bulk。
    const isSmallE2e = upstreamPath === '/__dsh/e2e'
      && (clientSaysStream || declaredLen <= RT_E2E_MAX_REQ_BYTES)
    const preferredLane = (isRealtimeControlPath(upstreamPath) || isSmallE2e) ? 'rt' : 'bulk'
    const agent = this.pickAgent(preferredLane)
    if (!agent) {
      return sendJson(res, 503, { error: 'agent_offline', hostId: this.hostId }, corsHeaders)
    }
    // 大请求体不落内存：直接按块边读边封 REQ_CHUNK 帧推给宿主机。
    // 旧实现把整个 body 读进内存后再切块，上传大文件时峰值内存等于文件大小，
    // 且必须等到最后一个字节才发出第一帧，首字节时延与内存都随文件线性增长。
    const wantsStreaming = hasBody
      && agent.protoVer >= 2
      && !isRealtimeControlPath(upstreamPath)
      && (declaredLen > REQ_CHUNK_BYTES || clientSaysStream)

    let bodyBuf = null
    if (hasBody && !wantsStreaming) {
      try {
        bodyBuf = await readRequestBody(req)
      } catch (err) {
        return sendJson(res, 413, { error: String(err?.message || 'body_error') }, corsHeaders)
      }
    }

    const id = randomUUID()
    const clientIp = extractClientIp(req, this.trustedProxySet)
    this.accountStore?.recordTraffic?.(this.hostId, {
      bytesUp: bodyBuf ? bodyBuf.length : 0,
      requests: 1,
      clientIp,
    })
    const fwdHeaders = scrubForwardHeaders(req)
    const isHttps = isHttpsRequest(req)
    const entry = {
      res,
      agent,
      hostId: this.hostId,
      clientIp,
      setHostCookie,
      isHttps,
      corsOrigin,
      forceNoStore: upstreamPath.startsWith('/__dsh/'),
      started: false,
      timer: null,
    }

    const armTimer = (ms) => {
      if (entry.timer) clearTimeout(entry.timer)
      entry.timer = setTimeout(() => {
        this.pending.delete(id)
        if (!entry.started) {
          sendJson(res, 504, { error: 'agent_timeout', hostId: this.hostId })
        } else if (!res.writableEnded) {
          try { res.destroy(new Error('stream timeout')) } catch {}
        }
      }, ms)
      entry.timer.unref?.()
    }
    entry.armTimer = armTimer
    armTimer(FIRST_BYTE_TIMEOUT_MS)
    this.pending.set(id, entry)

    res.on('close', () => {
      if (this.pending.has(id) && !res.writableEnded) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        // 通知宿主机立即取消对应的上游请求，避免已断开的下载继续白白占用上行带宽
        try {
          if (entry.agent?.ws && !entry.agent.ws.closed) {
            entry.agent.ws.sendText(JSON.stringify({ type: 'req-cancel', id }))
          }
        } catch {}
      }
    })

    const meta = {
      id,
      method: req.method,
      path: `${upstreamPath}${url.search}`,
      headers: fwdHeaders,
    }

    // ── 流式上行：边读边封 REQ_CHUNK，内存峰值降到一帧，首帧不必等整个 body 到齐
    if (wantsStreaming && agent.protoVer >= 2) {
      let received = 0
      let chunks = []
      let chunksLen = 0
      let inFlightBytes = 0
      let pausedForCredit = false
      let ended = false

      const frameMeta = Buffer.from(JSON.stringify({ id }), 'utf8')
      const headerLen = 4 + frameMeta.length
      // 直接把字节写进「帧头 + 载荷」的同一个缓冲：一次分配、一次拷贝，
      // 既保持流式（内存上限 ≈ 一个帧），又不为每块多做一次 subarray→copy。
      const emitFrame = (body, bodyLen) => {
        const out = Buffer.allocUnsafe(headerLen + bodyLen)
        out[0] = BIN_MAGIC
        out[1] = BIN_TYPE.REQ_CHUNK
        out[2] = (frameMeta.length >> 8) & 0xff
        out[3] = frameMeta.length & 0xff
        frameMeta.copy(out, 4)
        body.copy(out, headerLen, 0, bodyLen)
        inFlightBytes += bodyLen
        agent.ws.sendBinary(out)
      }

      const flushChunks = () => {
        if (chunksLen === 0 || agent.ws.closed) return
        if (chunks.length === 1 && chunks[0].length <= REQ_CHUNK_BYTES) {
          emitFrame(chunks[0], chunks[0].length)
        } else {
          let acc = Buffer.allocUnsafe(Math.min(chunksLen, REQ_CHUNK_BYTES))
          let accLen = 0
          for (const c of chunks) {
            let src = c
            while (src.length > 0) {
              const room = REQ_CHUNK_BYTES - accLen
              const take = Math.min(room, src.length)
              src.copy(acc, accLen, 0, take)
              accLen += take
              if (accLen === REQ_CHUNK_BYTES) {
                emitFrame(acc, accLen)
                acc = Buffer.allocUnsafe(Math.min(REQ_CHUNK_BYTES, Math.max(0, chunksLen)))
                accLen = 0
              }
              src = src.subarray(take)
            }
          }
          if (accLen > 0) emitFrame(acc, accLen)
        }
        chunks = []
        chunksLen = 0
      }

      const finish = (err) => {
        if (ended) return
        ended = true
        pausedForCredit = false
        req.removeListener('data', onData)
        req.removeListener('end', onEnd)
        req.removeListener('error', onError)
        req.removeListener('aborted', onAborted)
        try { req.resume() } catch {}
        try { flushChunks() } catch {}
        try {
          if (err) agent.ws.sendText(JSON.stringify({ type: 'req-cancel', id }))
          else agent.ws.sendText(JSON.stringify({ type: 'req-end', id }))
        } catch {}
      }

      const onData = (chunk) => {
        if (ended || agent.ws.closed) return
        received += chunk.length
        if (received > MAX_REQ_BODY_BYTES) {
          finish(true)
          clearTimeout(entry.timer)
          this.pending.delete(id)
          sendJson(res, 413, { error: 'request_body_too_large' }, corsHeaders)
          try { req.destroy() } catch {}
          return
        }
        this.accountStore?.recordTraffic?.(this.hostId, { bytesUp: chunk.length })
        chunks.push(chunk)
        chunksLen += chunk.length
        if (chunksLen >= REQ_CHUNK_BYTES) {
          try { flushChunks() } catch {}
        }
        if (creditEnabled && inFlightBytes >= UPLOAD_CREDIT_WINDOW_BYTES && !pausedForCredit) {
          pausedForCredit = true
          try { req.pause() } catch {}
        }
      }

      const onEnd = () => finish(false)
      const onError = () => finish(true)
      const onAborted = () => finish(true)
      const creditEnabled = agent.capabilities?.has('upload-credit-v1') === true
      const onCredit = (creditBytes) => {
        if (!creditEnabled || ended) return
        inFlightBytes = Math.max(0, inFlightBytes - Math.max(0, Number(creditBytes) || 0))
        if (pausedForCredit && inFlightBytes + REQ_CHUNK_BYTES <= UPLOAD_CREDIT_WINDOW_BYTES) {
          pausedForCredit = false
          try { req.resume() } catch {}
        }
      }
      entry.onUploadCredit = onCredit

      try {
        agent.ws.sendText(JSON.stringify({
          type: 'req-start', ...meta,
          ...(creditEnabled ? { creditWindow: UPLOAD_CREDIT_WINDOW_BYTES } : {}),
        }))
      } catch (err) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        return sendJson(res, 502, { error: 'agent_send_failed', detail: String(err?.message || err) })
      }
      req.on('data', onData)
      req.on('end', onEnd)
      req.on('error', onError)
      req.on('aborted', onAborted)
      return
    }

    try {
      if (agent.protoVer >= 2) {
        if (!bodyBuf || bodyBuf.length <= REQ_CHUNK_BYTES) {
          agent.ws.sendBinary(encodeBinFrame(BIN_TYPE.REQ, meta, bodyBuf))
        } else {
          agent.ws.sendText(JSON.stringify({ type: 'req-start', ...meta }))
          for (let off = 0; off < bodyBuf.length; off += REQ_CHUNK_BYTES) {
            const slice = bodyBuf.subarray(off, Math.min(off + REQ_CHUNK_BYTES, bodyBuf.length))
            agent.ws.sendBinary(encodeBinFrame(BIN_TYPE.REQ_CHUNK, { id }, slice))
          }
          agent.ws.sendText(JSON.stringify({ type: 'req-end', id }))
        }
      } else {
        if (!bodyBuf || bodyBuf.length <= REQ_CHUNK_BYTES) {
          agent.ws.sendText(JSON.stringify({
            type: 'req',
            ...meta,
            bodyB64: bodyBuf && bodyBuf.length > 0 ? bodyBuf.toString('base64') : null,
          }))
        } else {
          agent.ws.sendText(JSON.stringify({ type: 'req-start', ...meta }))
          for (let off = 0; off < bodyBuf.length; off += REQ_CHUNK_BYTES) {
            const slice = bodyBuf.subarray(off, Math.min(off + REQ_CHUNK_BYTES, bodyBuf.length))
            agent.ws.sendText(JSON.stringify({ type: 'req-chunk', id, dataB64: slice.toString('base64') }))
          }
          agent.ws.sendText(JSON.stringify({ type: 'req-end', id }))
        }
      }
    } catch (err) {
      clearTimeout(entry.timer)
      this.pending.delete(id)
      sendJson(res, 502, { error: 'agent_send_failed', detail: String(err?.message || err) })
    }
  }

  handleClientWsUpgrade(req, socket, head, url, { upstreamPath, setHostCookie }) {
    const isMedia = isMediaWsRequest(req.headers, upstreamPath)
    const agent = this.pickAgent(isMedia ? 'media' : 'rt')
    if (!agent) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n\r\n{"error":"agent_offline"}')
      return
    }
    const strictEnforced = this.blindRelayOnly || this.isStrictE2e()
    if (strictEnforced && (upstreamPath !== '/__dsh/ws' || hasForbiddenSecretQuery(url))) {
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"e2e_strict_required"}')
      return
    }

    const extraHeaders = []
    if (setHostCookie && this.hostId) {
      const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
      extraHeaders.push(`Set-Cookie: ${HOST_COOKIE_NAME}=${this.hostId}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`)
    }
    const clientWs = acceptUpgradeWithExtraHeaders(req, socket, head, { maxPayload: 64 * 1024 * 1024, extraHeaders })
    if (!clientWs) return

    const bridgeId = randomUUID()
    const clientLane = agent.lane || 'rt'
    const clientIp = extractClientIp(req, this.trustedProxySet)
    const clientRec = {
      ws: clientWs,
      lane: isMedia ? 'media' : clientLane,
      ip: clientIp,
      connectedAt: Date.now(),
      lastActivityAt: Date.now(),
      bytesUp: 0,
      bytesDown: 0,
      mediaPaused: false,
      overHardLimitSince: 0,
      drainHooked: false,
    }
    this.clients.set(bridgeId, clientRec)
    this.accountStore?.recordTraffic?.(this.hostId, { clientIp })
    clientWs.on('pong', () => { clientRec.lastActivityAt = Date.now() })
    clientWs.on('ping', () => { clientRec.lastActivityAt = Date.now() })

    const fwdHeaders = scrubForwardHeaders(req)
    try {
      agent.ws.sendText(JSON.stringify({
        type: 'ws-open',
        id: bridgeId,
        path: `${upstreamPath}${url.search}`,
        headers: fwdHeaders,
        ...(isMedia ? { lane: 'media' } : {}),
      }))
    } catch {
      this.clients.delete(bridgeId)
      try { clientWs.close(1011, 'agent send failed') } catch {}
      return
    }

    clientWs.on('message', (payload, isText) => {
      clientRec.lastActivityAt = Date.now()
      const targetAgent = this.pickAgent(clientLane)
      if (!targetAgent) {
        try { clientWs.close(1011, 'agent offline') } catch {}
        return
      }
      const nBytes = payload?.length || 0
      clientRec.bytesUp += nBytes
      if (nBytes > 0) this.accountStore?.recordTraffic?.(this.hostId, { bytesUp: nBytes })
      try {
        if (isText) {
          targetAgent.ws.sendText(JSON.stringify({ type: 'ws-frame', id: bridgeId, bin: false, data: payload.toString('utf8') }))
        } else if (targetAgent.protoVer >= 2) {
          targetAgent.ws.sendBinary(encodeBinFrame(BIN_TYPE.WS_BIN, { id: bridgeId }, payload))
        } else {
          targetAgent.ws.sendText(JSON.stringify({ type: 'ws-frame', id: bridgeId, bin: true, data: payload.toString('base64') }))
        }
      } catch {}
    })

    const onClientClose = (code = 1000, reason = '') => {
      const cur = this.clients.get(bridgeId)
      if (!cur) return
      this.clients.delete(bridgeId)
      this.accountStore?.recordClientWsSession?.(this.hostId, {
        ip: cur.ip,
        startedAt: cur.connectedAt,
        endedAt: Date.now(),
        bytesUp: cur.bytesUp,
        bytesDown: cur.bytesDown,
      })
      const targetAgent = this.pickAgent(clientLane)
      if (targetAgent) {
        try {
          targetAgent.ws.sendText(JSON.stringify({
            type: 'ws-close',
            id: bridgeId,
            code: sanitizeCloseCode(code),
            reason: String(reason || '').slice(0, 120),
          }))
        } catch {}
      }
    }
    clientWs.on('close', onClientClose)
    clientWs.on('error', () => onClientClose(1011, 'client error'))
  }

  #onAgentBinary(record, raw) {
    const frame = decodeBinFrame(raw)
    if (!frame) return
    const { type, meta, payload } = frame
    if (type === BIN_TYPE.RES && meta?.id) {
      const entry = this.pending.get(meta.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(meta.id)
      const status = Number(meta.status) || 200
      if (!NULL_BODY_STATUSES.has(status) && payload.length > 0) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: payload.length })
      }
      if (!entry.res.headersSent) {
        applyResponseHeaders(entry.res, meta.headers, entry)
        if (!NULL_BODY_STATUSES.has(status)) {
          entry.res.setHeader('content-length', payload.length)
        }
        entry.res.writeHead(status)
      }
      if (!entry.res.writableEnded) {
        if (NULL_BODY_STATUSES.has(status)) entry.res.end()
        else entry.res.end(payload)
      }
      return
    }
    if (type === BIN_TYPE.RES_CHUNK && meta?.id) {
      const entry = this.pending.get(meta.id)
      if (!entry || !entry.started) return
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      if (payload.length > 0 && !entry.res.writableEnded) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: payload.length })
        try {
          entry.res.write(payload)
        } catch {
          clearTimeout(entry.timer)
          this.pending.delete(meta.id)
        }
      }
      return
    }
    if (type === BIN_TYPE.WS_BIN && meta?.id) {
      const client = this.clients.get(meta.id)
      if (client) {
        const now = Date.now()
        client.lastActivityAt = now
        if (client.lane === 'media') {
          const bufNow = client.ws.bufferedAmount
          if (bufNow > MEDIA_CLIENT_HARD_LIMIT) {
            if (!client.overHardLimitSince) client.overHardLimitSince = now
            else if (now - client.overHardLimitSince >= MEDIA_HARD_LIMIT_GRACE_MS) {
              try { client.ws.close(4008, 'media backpressure timeout') } catch {}
              return
            }
          } else {
            client.overHardLimitSince = 0
          }
          if (!client.mediaPaused && bufNow > MEDIA_CLIENT_HIGH_WATER) {
            client.mediaPaused = true
            try {
              record.ws.sendText(JSON.stringify({
                type: 'media-backpressure',
                id: meta.id,
                paused: true,
                buffered: bufNow,
              }))
            } catch {}
            if (!client.drainHooked) {
              client.drainHooked = true
              const onDrain = () => {
                client.drainHooked = false
                if (!this.clients.has(meta.id)) return
                if (client.ws.bufferedAmount <= MEDIA_CLIENT_LOW_WATER && client.mediaPaused) {
                  client.mediaPaused = false
                  const targetAgent = this.pickAgent(client.lane)
                  try {
                    targetAgent?.ws?.sendText(JSON.stringify({
                      type: 'media-backpressure',
                      id: meta.id,
                      paused: false,
                      buffered: client.ws.bufferedAmount,
                    }))
                  } catch {}
                } else if (client.mediaPaused) {
                  client.drainHooked = true
                  client.ws.socket?.once?.('drain', onDrain)
                }
              }
              client.ws.socket?.once?.('drain', onDrain)
            }
          }
        }
        if (payload.length > 0) {
          client.bytesDown += payload.length
          this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: payload.length })
        }
        try { client.ws.sendBinary(payload) } catch {}
      }
    }
  }

  #onAgentText(record, raw) {
    let msg
    try { msg = JSON.parse(raw) } catch { return }

    if (msg.type === 'upload-credit' && typeof msg.id === 'string') {
      const entry = this.pending.get(msg.id)
      if (entry?.agent === record) entry.onUploadCredit?.(msg.bytes)
      return
    }

    if (msg.type === 'agent-policy') {
      const nextMode = msg.e2eStrict ? 'strict' : 'optional'
      for (const a of this.allAgents) a.e2eMode = nextMode
      return
    }

    if (msg.type === 'rotate-channel-secret') {
      if (!this.accountStore?.rotateHostSecretByHostId) {
        try {
          record.ws.sendText(JSON.stringify({
            type: 'channel-secret-rotate-failed',
            reqId: String(msg.reqId || ''),
            error: 'rotation_unsupported',
          }))
        } catch {}
        return
      }
      const next = this.accountStore.rotateHostSecretByHostId(this.hostId)
      if (next?.ok && next.agentSecret) {
        try {
          record.ws.sendText(JSON.stringify({
            type: 'channel-secret-rotated',
            reqId: String(msg.reqId || ''),
            hostId: next.hostId,
            secret: next.agentSecret,
            rotatedAt: next.rotatedAt,
          }))
        } catch {}
      } else {
        try {
          record.ws.sendText(JSON.stringify({
            type: 'channel-secret-rotate-failed',
            reqId: String(msg.reqId || ''),
            error: next?.error || 'rotate_failed',
          }))
        } catch {}
      }
      return
    }

    if (msg.type === 'res' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(msg.id)
      const status = Number(msg.status) || 200
      const body = msg.bodyB64
        ? Buffer.from(msg.bodyB64, 'base64')
        : (msg.body ? Buffer.from(msg.body) : Buffer.alloc(0))
      if (!NULL_BODY_STATUSES.has(status) && body.length > 0) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: body.length })
      }
      if (!entry.res.headersSent) {
        applyResponseHeaders(entry.res, msg.headers, entry)
        if (!NULL_BODY_STATUSES.has(status)) {
          entry.res.setHeader('content-length', body.length)
        }
        entry.res.writeHead(status)
      }
      if (!entry.res.writableEnded) {
        if (NULL_BODY_STATUSES.has(status)) entry.res.end()
        else entry.res.end(body)
      }
      return
    }

    if (msg.type === 'res-start' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry || entry.started) return
      entry.started = true
      const status = Number(msg.status) || 200
      if (!entry.res.headersSent) {
        applyResponseHeaders(entry.res, msg.headers, entry)
        // 禁止 Nginx/反代缓冲流式分块与 SSE，确保首字节和每块数据零延迟直达浏览器
        entry.res.setHeader('x-accel-buffering', 'no')
        entry.res.writeHead(status)
      }
      if (NULL_BODY_STATUSES.has(status)) {
        clearTimeout(entry.timer)
        this.pending.delete(msg.id)
        if (!entry.res.writableEnded) entry.res.end()
        return
      }
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      return
    }

    if (msg.type === 'res-chunk' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry || !entry.started) return
      entry.armTimer(STREAM_IDLE_TIMEOUT_MS)
      const bytes = msg.dataB64 ? Buffer.from(msg.dataB64, 'base64') : Buffer.alloc(0)
      if (bytes.length > 0 && !entry.res.writableEnded) {
        this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: bytes.length })
        try {
          entry.res.write(bytes)
        } catch {
          clearTimeout(entry.timer)
          this.pending.delete(msg.id)
        }
      }
      return
    }

    if (msg.type === 'res-end' && msg.id) {
      const entry = this.pending.get(msg.id)
      if (!entry) return
      clearTimeout(entry.timer)
      this.pending.delete(msg.id)
      if (!entry.res.writableEnded) {
        if (msg.error) {
          try { entry.res.destroy(new Error(String(msg.error))) } catch {}
        } else {
          entry.res.end()
        }
      }
      return
    }

    if (msg.type === 'ws-frame' && msg.id) {
      const client = this.clients.get(msg.id)
      if (client) {
        try {
          if (msg.bin) {
            const buf = Buffer.from(msg.data || '', 'base64')
            client.bytesDown += buf.length
            if (buf.length > 0) this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: buf.length })
            client.ws.sendBinary(buf)
          } else {
            const txt = String(msg.data ?? '')
            const n = Buffer.byteLength(txt, 'utf8')
            client.bytesDown += n
            if (n > 0) this.accountStore?.recordTraffic?.(this.hostId, { bytesDown: n })
            client.ws.sendText(txt)
          }
        } catch {}
      }
      return
    }

    if (msg.type === 'ws-close' && msg.id) {
      const client = this.clients.get(msg.id)
      if (client) {
        this.clients.delete(msg.id)
        this.accountStore?.recordClientWsSession?.(this.hostId, {
          ip: client.ip,
          startedAt: client.connectedAt,
          endedAt: Date.now(),
          bytesUp: client.bytesUp,
          bytesDown: client.bytesDown,
        })
        try {
          client.ws.close(sanitizeCloseCode(msg.code), String(msg.reason || '').slice(0, 120))
        } catch {}
      }
    }
  }

  #onAgentClosed(record) {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.agent === record) {
        clearTimeout(entry.timer)
        this.pending.delete(id)
        if (!entry.started) {
          sendJson(entry.res, 502, { error: 'agent_disconnected', hostId: this.hostId })
        } else if (!entry.res.writableEnded) {
          try { entry.res.destroy(new Error('agent disconnected')) } catch {}
        }
      }
    }
    if (this.allAgents.size === 0) {
      const startedAt = this.onlineSince
      this.onlineSince = 0
      this.accountStore?.recordAgentDisconnect?.(this.hostId, {
        ip: record.ip || this.lastHostIp || '',
        startedAt,
        endedAt: Date.now(),
        fullyOffline: true,
      })
      for (const [bridgeId, client] of [...this.clients.entries()]) {
        this.clients.delete(bridgeId)
        this.accountStore?.recordClientWsSession?.(this.hostId, {
          ip: client.ip,
          startedAt: client.connectedAt,
          endedAt: Date.now(),
          bytesUp: client.bytesUp,
          bytesDown: client.bytesDown,
        })
        try { client.ws.close(1011, 'agent disconnected') } catch {}
      }
    }
  }
}

/** 创建自托管中转枢纽服务实例（支持编程式单测与独立常驻运行）。 */
export function createGatewayServer({
  host = '127.0.0.1',
  port = 44692,
  adminHost = host,
  adminPort = null,
  adminMaxFailures = 5,
  maxHostsPerAccount = 50,
  dataDir = join(homedir(), '.dsh-gateway-hub'),
  publicUrl = '',
  clientUrlTemplate = '',
  requireAccount = true,
  randomSlug = false,
  blindRelayOnly = false,
  trustedProxyIps = ['127.0.0.1', '::1'],
  authEmbedAllowedOrigins = [],
  corsAllowedOrigins = [],
  smtp = null,
  sendMail = null,
  turnstileSitekey = '',
  turnstileSecret = '',
  turnstileVerifier = null,
  githubClientId = '',
  githubClientSecret = '',
  githubCallbackUrl = '',
  githubFetcher = null,
  adminPassword = '',
  sessionSecret = '',
  accountTicketSecret = '',
  appLoginKey = '',
  appLoginMaxFailures = 8,
  sendCodeLimits = null,
  logger = console,
} = {}) {
  const store = new HostSecretStore(dataDir ? join(dataDir, 'hosts.json') : null)
  const trustedProxySet = new Set(
    (Array.isArray(trustedProxyIps) ? trustedProxyIps : String(trustedProxyIps || '').split(','))
      .map((s) => normalizeRemoteAddr(s))
      .filter(Boolean),
  )
  const allowedCorsOrigins = parseOriginList(corsAllowedOrigins)
  const resolvedSendMail = typeof sendMail === 'function'
    ? sendMail
    : (smtp?.user && smtp?.pass
      ? (payload) => sendVerificationEmail(smtp, payload)
      : null)

  const accountStore = new HubAccountStore({
    dataDir,
    publicUrl,
    randomSlug,
    turnstileSitekey,
    turnstileSecret,
    turnstileVerifier,
    adminPassword,
    adminMaxFailures,
    maxHostsPerAccount,
    sessionSecret,
    accountTicketSecret,
    sendMail: resolvedSendMail,
    sendCodeLimits,
    logger,
  })
  const rooms = new Map() // hostId -> HostRoom
  const latencyRateBuckets = new Map() // ip -> { tokens, updatedAt, lastSeenAt }
  let latencySweepAt = Date.now()
  const clientEntryTemplate = String(clientUrlTemplate || '').trim()

  // ── App 原生登录专用通道 ──
  // App 不跑浏览器，无法完成 Cloudflare Turnstile 人机验证；用「App 凭据（请求头）+ 每 IP
  // 与账号的失败次数限速/锁定窗口」替代浏览器人机验证，复用同一套账号口令校验与会话签发。
  // 普通网页登录不受影响，仍必须经过 Turnstile。
  const appLoginKeyNormalized = String(appLoginKey || '').trim()
  const appLoginMaxFailuresValue = Math.max(1, Number(appLoginMaxFailures) || 5)
  const appLoginLockMs = 15 * 60 * 1000
  /** @type {Map<string,{failures:number, lockedUntil:number}>} key = ip|email */
  const appLoginAttempts = new Map()
  function appLoginBucketKey(ip, email) {
    return `${normalizeRemoteAddr(ip) || 'unknown'}|${String(email || '').trim().toLowerCase()}`
  }
  function appLoginState(ip, email) {
    const key = appLoginBucketKey(ip, email)
    const rec = appLoginAttempts.get(key) || { failures: 0, lockedUntil: 0 }
    if (rec.lockedUntil && rec.lockedUntil <= Date.now()) {
      rec.failures = 0
      rec.lockedUntil = 0
    }
    appLoginAttempts.set(key, rec)
    return { key, rec }
  }
  function appLoginLocked(rec) {
    return Boolean(rec.lockedUntil && rec.lockedUntil > Date.now())
  }
  function appLoginFail(rec) {
    rec.failures += 1
    if (rec.failures >= appLoginMaxFailuresValue) rec.lockedUntil = Date.now() + appLoginLockMs
  }
  function appLoginOk(key) {
    appLoginAttempts.delete(key)
  }

  // ── 宿主机插件实时上报的托管链接状态（内存态，不落盘）─────────────────────
  // 账号托管优先：插件只上报 hostId/publicUrl/E2E 元数据（kid/指纹），
  // 绝不上报 DSH 网关明文 launch token 或连接密码；票据由本网关签发，过期自动续。
  // key = hostId(lower)，短 TTL，插件重连时自动重报。
  /** @type {Map<string,{hostId:string,publicUrl:string,email:string,e2e:object,state:string,updatedAt:number,expiresAt:number}>} */
  const hostLinks = new Map()
  const HOST_LINK_TTL_MS = 30 * 60 * 1000
  function saveHostLink(hostId, rec) {
    const key = String(hostId || '').trim().toLowerCase()
    if (!key) return null
    const now = Date.now()
    const saved = {
      hostId: key,
      publicUrl: String(rec.publicUrl || ''),
      email: String(rec.email || ''),
      e2e: rec.e2e && typeof rec.e2e === 'object' ? rec.e2e : {},
      state: String(rec.state || 'connected'),
      lanEndpoints: sanitizeLanEndpoints(rec.lanEndpoints),
      lanUpdatedAt: Number(rec.lanUpdatedAt || now),
      updatedAt: now,
      expiresAt: now + HOST_LINK_TTL_MS,
    }
    hostLinks.set(key, saved)
    return saved
  }
  function getHostLink(hostId) {
    const key = String(hostId || '').trim().toLowerCase()
    const rec = key ? hostLinks.get(key) : null
    if (!rec) return null
    if (rec.expiresAt <= Date.now()) {
      hostLinks.delete(key)
      return null
    }
    return rec
  }

  // 插件内嵌登录页（/auth）用的短票据：HMAC(派生密钥, 客户端 IP)。
  // 页面里只出现这份按 IP 派生的票据，DSH_APP_LOGIN_KEY 原文永不下发；
  // 票据离开该 IP 即失效，避免被直接分享拿去刷注册/登录。
  const appGateSecret = appLoginKeyNormalized
    ? createHash('sha256').update(`dsh-hub-app-gate:${appLoginKeyNormalized}`).digest()
    : null
  function appGateToken(req) {
    if (!appGateSecret) return ''
    const ip = extractClientIp(req, trustedProxySet) || 'unknown'
    return createHmac('sha256', appGateSecret).update(String(ip)).digest('hex').slice(0, 48)
  }
  function safeEqualText(a, b) {
    const left = Buffer.from(String(a || ''), 'utf8')
    const right = Buffer.from(String(b || ''), 'utf8')
    if (left.length === 0 || left.length !== right.length) return false
    return timingSafeEqual(left, right)
  }

  function appKeyValid(req) {
    if (!appLoginKeyNormalized) return false
    const provided = String(req.headers['x-quaybot-app-key'] || '').trim()
    if (safeEqualHex(provided, appLoginKeyNormalized)) return true
    // 内嵌登录页：票据或同 IP 派生的短票据均可通过，等价于「浏览器里的 App 通道」
    const gate = String(req.headers['x-quaybot-app-gate'] || '').trim()
    if (gate && appGateSecret) {
      const expected = appGateToken(req)
      if (expected && safeEqualText(gate, expected)) return true
    }
    return false
  }

  function getRoom(hostId) {
    const key = String(hostId || '').toLowerCase()
    let room = rooms.get(key)
    if (!room) {
      room = new HostRoom(key, logger, accountStore, {
        blindRelayOnly,
        trustedProxySet,
        corsAllowedOrigins: allowedCorsOrigins,
      })
      rooms.set(key, room)
    }
    return room
  }

  function stripHostPrefixPath(pathname, stripPrefix) {
    if (!stripPrefix) return pathname
    if (pathname === stripPrefix) return '/'
    if (pathname.startsWith(`${stripPrefix}/`)) return pathname.slice(stripPrefix.length) || '/'
    return pathname
  }

  function isAdminAuthed(req) {
    const cookies = parseCookies(req.headers.cookie || '')
    return accountStore.verifyAdminCookieToken(cookies[ADMIN_COOKIE_NAME] || '')
  }

  function currentUserEmail(req) {
    const cookies = parseCookies(req.headers.cookie || '')
    return accountStore.verifyUserCookieToken(cookies[USER_COOKIE_NAME] || '')
  }

  function userCookieHeader(email, req) {
    const token = accountStore.issueUserCookieToken(email)
    const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
    // 与 hub-accounts.mjs 的 USER_COOKIE_TTL_MS（30 天）保持一致
    return `${USER_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`
  }

  // GitHub 深链回调票据：App 用浏览器完成 OAuth 后，服务端签一次性票据并 302 到 quaybot:// 深链，
  // App 拿票据调 app-consume-oauth-ticket 换会话 Cookie。票据 5 分钟有效、一次性消费。
  const appOAuthTickets = new Map()
  function issueAppOAuthTicket(email) {
    const token = randomUUID().replace(/-/g, '') + randomUUID().replace(/-/g, '')
    appOAuthTickets.set(token, { email, exp: Date.now() + 5 * 60 * 1000 })
    return token
  }
  function consumeAppOAuthTicket(token) {
    const rec = appOAuthTickets.get(String(token || ''))
    if (!rec) return null
    appOAuthTickets.delete(String(token || ''))
    if (rec.exp < Date.now()) return null
    return rec.email
  }

  // 插件 WebView GitHub 登录：一次性凭据票据（hostId/secret 只存服务端内存，agentSecret 不进 URL）
  const pluginGithubTickets = new Map()
  function issuePluginGithubTicket(payload) {
    const token = randomUUID().replace(/-/g, '') + randomUUID().replace(/-/g, '')
    pluginGithubTickets.set(token, { payload, exp: Date.now() + 5 * 60 * 1000 })
    return token
  }
  function consumePluginGithubTicket(token) {
    const key = String(token || '')
    const rec = pluginGithubTickets.get(key)
    if (!rec) return null
    pluginGithubTickets.delete(key)
    if (rec.exp < Date.now()) return null
    return rec.payload
  }
  function isAllowedPluginReturnUrl(raw) {
    try {
      const u = new URL(String(raw || ''))
      if (u.protocol !== 'https:' && u.protocol !== 'http:') return false
      const host = u.hostname.toLowerCase()
      const allow = new Set(['localhost', '127.0.0.1', 'meapi.cc.cd', 'quaybot.cc.cd'])
      if (allow.has(host) || host.endsWith('.meapi.cc.cd') || host.endsWith('.quaybot.cc.cd')) return true
      try { if (new URL(String(publicUrl || '')).hostname.toLowerCase() === host) return true } catch {}
      return false
    } catch { return false }
  }

  const normalizeEmailSafe = (v) => String(v || '').trim().toLowerCase()

  function buildEntryUrl(hostId, reqOrigin) {
    const base = String(reqOrigin || publicUrl || '').replace(/\/+$/, '')
    if (clientEntryTemplate) {
      return clientEntryTemplate
        .replace(/\{hostId\}/g, encodeURIComponent(hostId))
        .replace(/\{host\}/g, encodeURIComponent(hostId))
    }
    return base ? `${base}/${hostId}` : `/${hostId}`
  }

  function decorateHosts(hosts, reqOrigin) {
    return (Array.isArray(hosts) ? hosts : []).map((h) => {
      const stats = getRoom(h.hostId).getStatsSnapshot()
      return {
        ...h,
        entryUrl: h.entryUrl || buildEntryUrl(h.hostId, reqOrigin),
        online: Boolean(stats.online),
        agentConns: stats.agentConns,
      }
    })
  }

  function describeHosts(email, reqOrigin) {
    return accountStore.listHosts(email, reqOrigin).map((h) => {
      const stats = getRoom(h.hostId).getStatsSnapshot()
      const link = getHostLink(h.hostId)
      return {
        ...h,
        agentType: stats.agentType || h.agentType || '',
        online: Boolean(stats.online),
        agentConns: stats.agentConns,
        clientDeviceCount: stats.clientDeviceCount,
        entryUrl: buildEntryUrl(h.hostId, reqOrigin),
        // 托管链接状态：只有 kid/指纹等元数据，无明文 token；供 App 判断宿主 E2E 能力
        ...(link ? {
          managed: true,
          e2eKid: link.e2e?.kid || link.e2e?.pskKid || '',
          e2eFingerprint: link.e2e?.fingerprint || '',
          linkState: link.state,
          linkUpdatedAt: link.updatedAt,
          ...(stats.online && Array.isArray(link.lanEndpoints) && link.lanEndpoints.length > 0
            ? { lanEndpoints: link.lanEndpoints, lanUpdatedAt: link.lanUpdatedAt || link.updatedAt }
            : {}),
        } : { managed: false }),
      }
    })
  }

  function kickUserHosts(email, reason) {
    for (const h of accountStore.listHosts(email)) {
      rooms.get(h.hostId)?.kickAll(reason)
    }
  }

  async function handleControlRoutes(req, res, url) {
    const { pathname } = url
    const method = req.method || 'GET'
    const remoteIp = extractClientIp(req, trustedProxySet)
    const origin = requestOrigin(req)
    const effectivePublicUrl = publicUrl || origin

    // ── 浏览器页面 / 网页登录已移除：本网关仅服务 bot 客户端（public-bot / dsh-bot）。
    // 账号接口只保留带 X-QuayBot-App-Key 的 App 通道，见下方 /api/auth/app-*。

    // ── GitHub OAuth 网页 / 插件 / App 回调全部移除（浏览器登录流程）──
    // ── GitHub 授权登录回调链路（仅恢复 App 登录所需，不提供任何网页登录页面）──
    if (method === 'GET' && pathname === '/api/auth/github/start') {
      if (!githubClientId || !githubClientSecret) {
        return sendJson(res, 404, { ok: false, error: 'github_oauth_disabled' }), true
      }
      const email = String(url.searchParams.get('email') || '').trim()
      const appFlow = url.searchParams.get('app') === '1'
      const rawPurpose = String(url.searchParams.get('purpose') || '').trim().toLowerCase()
      const purpose = rawPurpose === 'session'
        ? 'session'
        : (rawPurpose === 'bind' ? 'bind' : (appFlow ? 'login' : 'bind'))
      const deviceKey = String(url.searchParams.get('deviceKey') || '').trim()
      const deviceLabel = String(url.searchParams.get('deviceLabel') || '').trim()
      const agentType = normalizeAgentType(url.searchParams.get('agentType') || '')
      const returnUrlRaw = String(url.searchParams.get('returnUrl') || '').trim()
      const returnUrl = isAllowedPluginReturnUrl(returnUrlRaw) ? returnUrlRaw : ''
      const state = accountStore.createGithubState({ email, purpose, remoteIp, app: appFlow, deviceKey, deviceLabel, agentType, returnUrl })
      const callback = String(githubCallbackUrl || '').trim()
        || `${String(effectivePublicUrl || '').replace(/\/+$/, '')}/auth/github/callback`
      const authUrl = new URL('https://github.com/login/oauth/authorize')
      authUrl.searchParams.set('client_id', githubClientId)
      authUrl.searchParams.set('redirect_uri', callback)
      authUrl.searchParams.set('state', state)
      authUrl.searchParams.set('scope', 'read:user user:email')
      authUrl.searchParams.set('allow_signup', 'true')
      res.writeHead(302, { location: authUrl.toString(), 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' })
      res.end()
      return true
    }
    if (method === 'GET' && (pathname === '/auth/github/callback' || pathname === '/api/auth/github/callback')) {
      if (!githubClientId || !githubClientSecret) {
        return sendJson(res, 404, { ok: false, error: 'github_oauth_disabled' }), true
      }
      const code = String(url.searchParams.get('code') || '').trim()
      const state = String(url.searchParams.get('state') || '').trim()
      const stateRec = accountStore.consumeGithubState(state)
      if (!code || !stateRec) {
        return sendJson(res, 400, { ok: false, error: 'github_oauth_invalid', message: 'GitHub 授权已取消或状态已失效，请重试' }), true
      }
      const callback = String(githubCallbackUrl || '').trim()
        || `${String(effectivePublicUrl || '').replace(/\/+$/, '')}/auth/github/callback`
      let exchanged
      try {
        exchanged = await exchangeGitHubProfile(code, callback, { clientId: githubClientId, clientSecret: githubClientSecret, fetcher: githubFetcher })
      } catch {
        exchanged = { ok: false, error: 'github_oauth_network_error' }
      }
      if (!exchanged?.ok) {
        return sendJson(res, 401, { ok: false, error: exchanged?.error || 'github_oauth_failed', message: 'GitHub 授权失败，请重试' }), true
      }
      const result = accountStore.githubLoginOrCreate({
        profile: exchanged.profile,
        stateRec,
        remoteIp,
        reqOrigin: origin,
      })
      if (!result?.ok) {
        return sendJson(res, result?.status || 400, result), true
      }
      const headers = { 'set-cookie': userCookieHeader(result.user.email, req) }
      // App 浏览器 intent 流程（?app=1）：签一次性票据，经完成页触发 quaybot:// 深链回传 App，
      // App 用票据调 app-consume-oauth-ticket 换会话 Cookie。Chrome 89+ 禁止 302 直接跳自定义 scheme，故用 JS 中转页。
      if (stateRec.app) {
        const ticket = issueAppOAuthTicket(result.user.email)
        const deepLink = `quaybot://auth/callback?ticket=${encodeURIComponent(ticket)}&email=${encodeURIComponent(result.user.email)}`
        const safeLink = String(deepLink).replace(/"/g, '&quot;').replace(/</g, '&lt;')
        const doneHtml = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>登录完成</title>
<style>body{font-family:system-ui;background:#0f1115;color:#e8eaed;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center}a{display:inline-block;margin-top:20px;padding:12px 24px;background:#2563eb;color:#fff;border-radius:10px;text-decoration:none;font-weight:600}</style></head><body><div>
<div style="font-size:42px">✅</div><h2>GitHub 授权成功</h2><p id="s">正在返回 QuayBot App…</p>
<a id="open" href="${safeLink}">打开 QuayBot App</a>
<p style="font-size:12px;color:#9aa0a6;margin-top:16px">若未自动跳转，请点上方按钮</p>
</div><script>
(function(){var link=${JSON.stringify(deepLink).replace(/</g,'\\u003c')};var n=0;function go(){n++;try{window.location.href=link}catch(e){}var s=document.getElementById('s');if(s)s.textContent='正在返回 App…（第 '+n+' 次）'}go();var t=setInterval(function(){if(n>=3){clearInterval(t)}else{go()}},1200)})();
</script></body></html>`
        return sendHtml(res, 200, doneHtml, { ...headers, 'referrer-policy': 'no-referrer', 'x-content-type-options': 'nosniff' })
      }
      // 桌面客户端会话登录（purpose=session）：不提前分配 remote，回传一次性票据供客户端换取 dsh_hub_user 会话 Cookie，
      // 随后由客户端根据实际在线的 Agent 按需调用 /api/account/hosts/enroll。
      if (stateRec.purpose === 'session' && stateRec.returnUrl && isAllowedPluginReturnUrl(stateRec.returnUrl)) {
        const ticket = issuePluginGithubTicket({
          sessionOnly: true,
          email: result.user.email,
          slug: result.user.slug,
          userCookieToken: accountStore.issueUserCookieToken(result.user.email),
        })
        const sep = stateRec.returnUrl.includes('?') ? '&' : '?'
        const dest = `${stateRec.returnUrl}${sep}dsh_github_ticket=${encodeURIComponent(ticket)}`
        res.writeHead(302, { location: dest, 'cache-control': 'no-store', ...headers })
        res.end()
        return true
      }
      // 插件 WebView 流程（purpose=bind）：注册设备、签发 agentSecret，生成一次性凭据票据回跳插件页面。
      if (stateRec.purpose === 'bind' && stateRec.returnUrl && isAllowedPluginReturnUrl(stateRec.returnUrl)) {
        let enroll = null
        try {
          enroll = accountStore.enrollDeviceHost({
            email: result.user.email,
            deviceKey: stateRec.deviceKey || '',
            deviceLabel: stateRec.deviceLabel || '',
            agentType: stateRec.agentType || '',
            isHostOnline: (hid) => Boolean(getRoom(hid)?.allAgents?.size),
            reqOrigin: origin,
          })
        } catch {}
        const ticket = issuePluginGithubTicket({
          email: result.user.email,
          hostId: enroll?.ok ? enroll.hostId : (result.user.hostId || result.user.slug),
          slug: result.user.slug,
          secret: enroll?.ok ? enroll.agentSecret : (result.user.agentSecret || ''),
          publicUrl: enroll?.ok && enroll.host ? buildEntryUrl(enroll.hostId, origin) : (result.user.publicUrl || ''),
          deviceLabel: stateRec.deviceLabel || result.user.deviceLabel || '',
          agentType: stateRec.agentType || enroll?.host?.agentType || '',
        })
        const sep = stateRec.returnUrl.includes('?') ? '&' : '?'
        const dest = `${stateRec.returnUrl}${sep}dsh_github_ticket=${encodeURIComponent(ticket)}`
        res.writeHead(302, { location: dest, 'cache-control': 'no-store', ...headers })
        res.end()
        return true
      }
      // WebView 流程：写会话 Cookie 并跳到设备页，App 在 baseUrl 下检测到 dsh_hub_user 即视为登录成功
      res.writeHead(302, { location: '/devices', 'cache-control': 'no-store', ...headers })
      res.end()
      return true
    }

    // 插件 WebView GitHub 登录：用回跳带来的票据换取完整凭据（含 agentSecret），票据一次性消费
    if (method === 'POST' && pathname === '/api/auth/github/plugin-ticket') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }), true }
      const payload = consumePluginGithubTicket(body.ticket)
      if (!payload || !payload.email) {
        return sendJson(res, 401, { ok: false, error: 'plugin_ticket_invalid', message: '登录票据无效或已过期，请重新授权' }), true
      }
      if (payload.sessionOnly) {
        const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
        const cookieToken = payload.userCookieToken || accountStore.issueUserCookieToken(payload.email)
        sendJson(res, 200, {
          ok: true,
          sessionOnly: true,
          email: payload.email,
          slug: payload.slug,
          gatewayUrl: publicUrl || origin,
          hosts: describeHosts(payload.email, effectivePublicUrl),
          ...(accountTicketSecret ? { accountTicketSecret } : {}),
        }, {
          'cache-control': 'no-store',
          'set-cookie': `${USER_COOKIE_NAME}=${cookieToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000${secureAttr}`,
        })
        return true
      }
      if (!payload.secret) {
        return sendJson(res, 409, { ok: false, error: 'plugin_password_setup_required', message: '该账号尚未设置中转密码，请先设置后再绑定' }), true
      }
      sendJson(res, 200, {
        ok: true,
        email: payload.email,
        hostId: payload.hostId,
        slug: payload.slug,
        secret: payload.secret,
        publicUrl: payload.publicUrl,
        deviceLabel: payload.deviceLabel,
        ...(payload.agentType ? { agentType: payload.agentType } : {}),
        gatewayUrl: publicUrl || origin,
        ...(accountTicketSecret ? { accountTicketSecret } : {}),
      }, { 'cache-control': 'no-store' })
      return true
    }

    // GitHub 深链回调票据换会话：App 带 appKey + 一次性 ticket 换 dsh_hub_user 会话 Cookie。
    if (method === 'POST' && pathname === '/api/auth/app-consume-oauth-ticket') {
      if (!appKeyValid(req)) return sendJson(res, 401, { ok: false, error: 'invalid_app_key', message: '客户端凭据无效' }), true
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }), true }
      const email = consumeAppOAuthTicket(body.ticket)
      if (!email) {
        return sendJson(res, 401, { ok: false, error: 'oauth_ticket_invalid', message: '授权票据无效或已过期，请重新登录' }), true
      }
      const user = accountStore.getUserByEmail(email)
      if (!user || user.disabled) {
        return sendJson(res, 403, { ok: false, error: 'account_disabled', message: '账号已被禁用' }), true
      }
      const safeUser = { email: user.email, slug: user.slug, hosts: describeHosts(user.email, effectivePublicUrl) }
      sendJson(res, 200, { ok: true, user: safeUser }, { 'set-cookie': userCookieHeader(email, req) })
      return true
    }

    // ── 宿主机插件托管状态上报 ──
    // 插件完成账号登录后用 X-Agent-Secret（与 /agent/<hostId> WSS 同一把）上报
    // hostId / publicUrl / E2E 元数据；只存内存、短 TTL，绝不含明文 token 或密码。
    // 这样 App 登录后 describeHosts/app-ticket 能得知宿主已就绪、E2E kid 是多少。
    // 已通过 agentSecret 认证的宿主机兜底拉取/恢复当前账号票据验签密钥（仅宿主机可调，普通 App 不可调）
    if (method === 'GET' && pathname === '/api/account/host/ticket-secret') {
      const hostId = String(req.headers['x-agent-host-id'] || '').trim().toLowerCase()
      const secret = String(req.headers['x-agent-secret'] || '').trim()
      if (!hostId || secret.length < 16) {
        return sendJson(res, 401, { ok: false, error: 'agent_secret_required' }), true
      }
      const auth = accountStore.verifyAgentCredentials(hostId, secret)
      if (!auth?.ok) {
        return sendJson(res, 403, { ok: false, error: auth?.error || 'agent_auth_rejected' }), true
      }
      if (!accountTicketSecret) {
        return sendJson(res, 503, { ok: false, error: 'account_ticket_secret_not_configured' }), true
      }
      return sendJson(res, 200, { ok: true, hostId, accountTicketSecret }, { 'cache-control': 'no-store' }), true
    }

    if (pathname === '/api/account/host/link') {
      const hostId = String(req.headers['x-agent-host-id'] || '').trim().toLowerCase()
      const secret = String(req.headers['x-agent-secret'] || '').trim()
      if (!hostId || secret.length < 16) {
        return sendJson(res, 401, { ok: false, error: 'agent_secret_required' }), true
      }
      const auth = accountStore.verifyAgentCredentials(hostId, secret)
      if (!auth?.ok) {
        return sendJson(res, 403, { ok: false, error: auth?.error || 'agent_auth_rejected' }), true
      }
      if (method === 'DELETE') {
        hostLinks.delete(hostId)
        return sendJson(res, 200, { ok: true, deleted: true }), true
      }
      if (method === 'POST') {
        let body
        try { body = await readJsonBody(req) } catch {
          return sendJson(res, 400, { ok: false, error: 'invalid_json' }), true
        }
        const rec = saveHostLink(hostId, {
          publicUrl: body.publicUrl || '',
          email: auth.user?.email || '',
          e2e: body.e2e || {},
          state: body.state || 'connected',
          lanEndpoints: body.lanEndpoints || [],
          lanUpdatedAt: body.lanUpdatedAt || Date.now(),
        })
        return sendJson(res, 200, { ok: true, hostId, expiresAt: rec.expiresAt, ...(accountTicketSecret ? { accountTicketSecret } : {}) }, { 'cache-control': 'no-store' }), true
      }
      if (method === 'GET') {
        const rec = getHostLink(hostId)
        return sendJson(res, 200, { ok: Boolean(rec), link: rec || null }), true
      }
      return sendJson(res, 405, { ok: false, error: 'method_not_allowed' }), true
    }

    // ── 账号认证接口（浏览器版 send-code / register / login 已移除，仅保留 App 版）──
    // 账号免密绑定票据：已登录账号凭会话 Cookie 为名下某台设备换取短期票据，
    // App 用票据在宿主机 E2EE bind（auth=account）免设备密码直连。
    // ── WebRTC P2P / TURN 短期凭证与同账号隔离信令（Protocol v1）──
    const verifyWebrtcCaller = (targetHostId = '') => {
      const email = currentUserEmail(req)
      if (email) {
        if (targetHostId) {
          const owns = describeHosts(email, effectivePublicUrl).some((h) => h.hostId.toLowerCase() === targetHostId.toLowerCase())
          if (!owns) return { ok: false, status: 403, error: 'host_not_owned' }
        }
        return { ok: true, role: 'client', email, deviceId: `client:${email}` }
      }
      const agentHostId = String(req.headers['x-agent-host-id'] || '').trim().toLowerCase()
      const agentSecret = String(req.headers['x-agent-secret'] || '').trim()
      if (agentHostId && agentSecret.length >= 16) {
        const auth = accountStore.verifyAgentCredentials(agentHostId, agentSecret)
        if (!auth?.ok) return { ok: false, status: 401, error: 'invalid_agent_credentials' }
        const ownerEmail = String(auth.email || auth.user?.email || '')
        if (targetHostId && targetHostId.toLowerCase() !== agentHostId) {
          const owns = ownerEmail && describeHosts(ownerEmail, effectivePublicUrl).some((h) => h.hostId.toLowerCase() === targetHostId.toLowerCase())
          if (!owns) return { ok: false, status: 403, error: 'host_not_owned' }
        }
        return { ok: true, role: 'host', email: ownerEmail, deviceId: agentHostId }
      }
      return { ok: false, status: 401, error: 'account_session_required' }
    }

    if (method === 'GET' && pathname === '/api/v1/turn/credentials') {
      const reqHostId = String(url.searchParams.get('hostId') || '').trim().toLowerCase()
      const caller = verifyWebrtcCaller(reqHostId)
      if (!caller.ok) {
        sendJson(res, caller.status, { ok: false, error: caller.error })
        return true
      }
      const turnSecret = String(process.env.DSH_TURN_SECRET || '').trim()
      const stunUrls = String(process.env.DSH_STUN_URLS || '').split(',').map((s) => s.trim()).filter(Boolean)
      const turnUrls = String(process.env.DSH_TURN_URLS || '').split(',').map((s) => s.trim()).filter(Boolean)
      if (!turnSecret || turnUrls.length === 0) {
        sendJson(res, 503, { ok: false, error: 'turn_not_configured', message: 'TURN server is not configured on this hub yet' })
        return true
      }
      const ttl = Math.max(60, Math.min(3600, Number(process.env.DSH_TURN_TTL_SECONDS || 300)))
      const devId = caller.deviceId.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 64) || 'peer'
      const expiresAt = Math.floor(Date.now() / 1000) + ttl
      const username = `${expiresAt}:${devId}`
      const credential = createHmac('sha1', turnSecret).update(username, 'utf8').digest('base64')
      const iceServers = []
      if (stunUrls.length > 0) iceServers.push({ urls: stunUrls })
      iceServers.push({ urls: turnUrls, username, credential })
      sendJson(res, 200, { ok: true, username, credential, ttlSeconds: ttl, expiresAt, iceServers }, { 'cache-control': 'no-store' })
      return true
    }

    if (pathname === '/api/v1/webrtc/signal' && (method === 'POST' || method === 'GET')) {
      if (!globalThis.__dshWebrtcSignals) globalThis.__dshWebrtcSignals = new Map()
      const sigMap = globalThis.__dshWebrtcSignals
      const cutoff = Date.now() - 60_000
      for (const [k, list] of sigMap.entries()) {
        const kept = list.filter((item) => item && item.ts >= cutoff)
        if (kept.length === 0) sigMap.delete(k)
        else sigMap.set(k, kept)
      }
      if (method === 'POST') {
        const preAuth = verifyWebrtcCaller('')
        if (!preAuth.ok) {
          sendJson(res, preAuth.status, { ok: false, error: preAuth.error })
          return true
        }
        readJsonBody(req, 96 * 1024).then((raw) => {
          if (!raw || typeof raw !== 'object') return sendJson(res, 400, { ok: false, error: 'invalid_json' })
          const hostId = String(raw?.hostId || raw?.targetDeviceId || '').trim().toLowerCase()
          const caller = verifyWebrtcCaller(hostId)
          if (!caller.ok) return sendJson(res, caller.status, { ok: false, error: caller.error })
          const type = String(raw?.type || '').trim()
          const connectionId = String(raw?.connectionId || '').trim()
          const targetRole = String(raw?.targetRole || (caller.role === 'client' ? 'host' : 'client')).trim()
          const allowed = new Set(['offer', 'answer', 'ice', 'transport.selected', 'close'])
          if (!allowed.has(type) || !connectionId || !hostId || (targetRole !== 'host' && targetRole !== 'client')) {
            return sendJson(res, 400, { ok: false, error: 'invalid_signal_payload' })
          }
          const key = `${caller.email || hostId}::${hostId}::${connectionId}::${targetRole}`
          const list = sigMap.get(key) || []
          if (list.length >= 64) list.shift()
          list.push({ type, hostId, connectionId, fromRole: caller.role, sdp: raw.sdp, candidate: raw.candidate, transport: raw.transport, ts: Date.now() })
          sigMap.set(key, list)
          return sendJson(res, 200, { ok: true, queued: list.length }, { 'cache-control': 'no-store' })
        }).catch(() => sendJson(res, 413, { ok: false, error: 'payload_too_large' }))
        return true
      }
      const hostId = String(url.searchParams.get('hostId') || '').trim().toLowerCase()
      const connectionId = String(url.searchParams.get('connectionId') || '').trim()
      const caller = verifyWebrtcCaller(hostId)
      if (!caller.ok) {
        sendJson(res, caller.status, { ok: false, error: caller.error })
        return true
      }
      if (!hostId) {
        sendJson(res, 400, { ok: false, error: 'missing_host_id' })
        return true
      }
      const myRole = caller.role
      const prefix = `${caller.email || hostId}::${hostId}::`
      const out = []
      if (connectionId) {
        const key = `${prefix}${connectionId}::${myRole}`
        const items = sigMap.get(key) || []
        sigMap.delete(key)
        out.push(...items)
      } else {
        for (const [k, items] of sigMap.entries()) {
          if (k.startsWith(prefix) && k.endsWith(`::${myRole}`)) {
            out.push(...items)
            sigMap.delete(k)
          }
        }
      }
      sendJson(res, 200, { ok: true, signals: out }, { 'cache-control': 'no-store' })
      return true
    }

    if (method === 'GET' && pathname === '/api/auth/app-ticket') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      const hostId = String(url.searchParams.get('hostId') || '').trim().toLowerCase()
      if (!hostId) {
        sendJson(res, 400, { ok: false, error: 'host_id_required', message: '缺少 hostId' })
        return true
      }
      // 只允许为本账号名下的设备签票，防止给别人的 hostId 签票越权。
      const owns = describeHosts(email, effectivePublicUrl).some((h) => h.hostId.toLowerCase() === hostId)
      if (!owns) {
        sendJson(res, 403, { ok: false, error: 'host_not_owned', message: '该设备不属于当前账号' })
        return true
      }
      const ticket = accountStore.issueAccountTicket({ email, hostId })
      if (!ticket) {
        sendJson(res, 500, { ok: false, error: 'ticket_failed', message: '票据签发失败' })
        return true
      }
      // 宿主机验签所需的派密钥公开参数固定，App 端只需 ticket 即可派生 bindKey。
      // 账号托管优先：一次响应同时带回连接地址，App 无需明文 token，凭 ticket 走 E2EE bind。
      const owned = describeHosts(email, effectivePublicUrl).find((h) => h.hostId.toLowerCase() === hostId)
      sendJson(res, 200, {
        ok: true,
        ticket,
        hostId,
        expiresInSec: 600,
        gatewayUrl: effectivePublicUrl,
        entryUrl: owned?.entryUrl || buildEntryUrl(hostId, effectivePublicUrl),
        managed: Boolean(owned?.managed),
      })
      return true
    }

    // ── App 原生登录通道 ──
    // 浏览器网页登录必经 Turnstile；原生 App 无浏览器人机验证能力，改用 App 凭据请求头
    // + 每（IP,账号）失败次数限速。凭据由服务端 DSH_APP_LOGIN_KEY 配置，未配置时该通道关闭。
    if (pathname === '/api/auth/app-check') {
      if (method !== 'GET' && method !== 'HEAD') {
        sendJson(res, 405, { ok: false, error: 'method_not_allowed' })
        return true
      }
      const enabled = appKeyValid(req)
      sendJson(res, 200, { ok: true, enabled })
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/app-login') {
      if (!appLoginKeyNormalized) {
        sendJson(res, 404, { ok: false, error: 'app_login_disabled', message: '服务端未开启 App 登录通道' })
        return true
      }
      if (!appKeyValid(req)) {
        sendJson(res, 401, { ok: false, error: 'invalid_app_key', message: '客户端凭据无效' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch {
        return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true
      }
      const email = normalizeEmailSafe(body.email)
      const { key, rec } = appLoginState(remoteIp, email)
      if (appLoginLocked(rec)) {
        const waitSec = Math.max(1, Math.ceil((rec.lockedUntil - Date.now()) / 1000))
        sendJson(res, 429, { ok: false, error: 'too_many_attempts', message: `登录失败次数过多，请在 ${waitSec} 秒后重试` })
        return true
      }
      const r = await accountStore.login({
        email: body.email,
        password: body.password,
        // App 通道以凭据+限速替代人机验证，显式跳过 Turnstile
        skipTurnstile: true,
        rotateAgentSecret: false,
        remoteIp,
        reqOrigin: origin,
      })
      if (!r.ok) {
        appLoginFail(rec)
        sendJson(res, r.status || 401, r)
        return true
      }
      appLoginOk(key)
      if (r.ok && r.user?.email) {
        // bot 客户端自动登记：同账号多设备分配 remote1/remote2…，回传一次性 agentSecret
        if (body.registerDevice === true) {
          const enrolled = accountStore.enrollDeviceHost({
            email: r.user.email,
            deviceKey: body.deviceKey,
            deviceLabel: body.deviceLabel,
            agentType: body.agentType,
            isHostOnline: (hid) => (rooms.get(hid)?.allAgents?.size || 0) > 0,
            reqOrigin: effectivePublicUrl,
          })
          if (!enrolled.ok) {
            sendJson(res, enrolled.status || 400, enrolled, { 'set-cookie': userCookieHeader(r.user.email, req) })
            return true
          }
          if (enrolled.rotated) rooms.get(enrolled.hostId)?.kickAll('host secret rotated')
          Object.assign(r.user, {
            hostId: enrolled.hostId,
            agentSecret: enrolled.agentSecret,
            agentSecretIssued: true,
            publicUrl: enrolled.host.publicUrl,
            deviceLabel: enrolled.host.label,
            agentType: enrolled.host.agentType || '',
            deviceCreated: enrolled.created,
          })
        }
        r.user.hosts = describeHosts(r.user.email, effectivePublicUrl)
        // 账号托管信任根：下发票据验签密钥，供宿主机插件写入本地 config.e2e.accountTicketSecret。
        // 只有 host 有 agentSecret（即 registerDevice 成功）时才下发，普通 App 用户拿不到。
        if (r.user.agentSecret && accountTicketSecret) {
          r.accountTicketSecret = accountTicketSecret
        }
      }
      sendJson(res, 200, r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    // ── App 原生账号管理：发验证码 / 注册 / 找回 ──
    // 这些端点与 app-login 一样用 App 凭据头替代浏览器 Turnstile。
    const appAuthDenied = () => sendJson(res, 401, { ok: false, error: 'invalid_app_key', message: '客户端凭据无效' })
    if (!appLoginKeyNormalized && (
      pathname === '/api/auth/app-send-code' ||
      pathname === '/api/auth/app-register' ||
      pathname === '/api/auth/app-reset-password' ||
      pathname === '/api/auth/app-rotate-secret'
    )) {
      sendJson(res, 404, { ok: false, error: 'app_login_disabled', message: '服务端未开启 App 账号通道' })
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/app-send-code') {
      if (!appKeyValid(req)) return appAuthDenied(), true
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.sendEmailCode({ email: body.email, purpose: body.purpose, remoteIp, reqOrigin: origin })
      sendJson(res, r.status || (r.ok ? 200 : 400), r, r.retryAfterSec ? { 'retry-after': String(r.retryAfterSec) } : {})
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/app-register') {
      if (!appKeyValid(req)) return appAuthDenied(), true
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const registerDevice = body.registerDevice === true
      const r = await accountStore.register({
        email: body.email, code: body.code, password: body.password, confirmPassword: body.confirmPassword,
        deviceKey: body.deviceKey, deviceLabel: body.deviceLabel, agentType: body.agentType,
        createDefaultHost: registerDevice,
        skipTurnstile: true, rotateAgentSecret: false, remoteIp, reqOrigin: origin,
      })
      if (r.ok && r.user?.email) {
        if (registerDevice && !r.user.agentSecret) {
          const enrolled = accountStore.enrollDeviceHost({
            email: r.user.email,
            deviceKey: body.deviceKey,
            deviceLabel: body.deviceLabel,
            agentType: body.agentType,
            isHostOnline: (hid) => (rooms.get(hid)?.allAgents?.size || 0) > 0,
            reqOrigin: effectivePublicUrl,
          })
          if (enrolled.ok) {
            Object.assign(r.user, {
              hostId: enrolled.hostId,
              agentSecret: enrolled.agentSecret,
              agentSecretIssued: true,
              publicUrl: enrolled.host.publicUrl,
              deviceLabel: enrolled.host.label,
              agentType: enrolled.host.agentType || '',
              deviceCreated: enrolled.created,
            })
          }
        }
        r.user.hosts = describeHosts(r.user.email, effectivePublicUrl)
        if (r.user.agentSecret && accountTicketSecret) {
          r.accountTicketSecret = accountTicketSecret
        }
      }
      sendJson(res, r.status || (r.ok ? 201 : 400), r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    if (method === 'POST' && pathname === '/api/auth/app-reset-password') {
      if (!appKeyValid(req)) return appAuthDenied(), true
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.resetPassword({
        email: body.email, code: body.code, password: body.password, confirmPassword: body.confirmPassword,
        skipTurnstile: true, rotateAgentSecret: body.rotateAgentSecret !== false, remoteIp, reqOrigin: origin,
      })
      if (r.ok && r.user?.email) r.user.hosts = describeHosts(r.user.email, effectivePublicUrl)
      sendJson(res, r.status || (r.ok ? 200 : 400), r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    // bot 客户端轮换通道密钥：旧密钥立即失效并踢掉在线旧 Agent
    if (method === 'POST' && pathname === '/api/auth/app-rotate-secret') {
      if (!appKeyValid(req)) return appAuthDenied(), true
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = await accountStore.login({
        email: body.email, password: body.password, skipTurnstile: true,
        rotateAgentSecret: true, remoteIp, reqOrigin: origin,
      })
      if (r.ok && r.rotated && r.user?.slug) rooms.get(r.user.slug)?.kickAll('agent secret rotated')
      if (r.ok && r.user?.email) r.user.hosts = describeHosts(r.user.email, effectivePublicUrl)
      sendJson(res, r.status || (r.ok ? 200 : 401), r,
        r.ok && r.user?.email ? { 'set-cookie': userCookieHeader(r.user.email, req) } : {})
      return true
    }

    // ── 账号会话与多主机（设备）管理 ──
    if (method === 'POST' && (pathname === '/api/auth/logout' || pathname === '/api/account/logout')) {
      sendJson(res, 200, { ok: true }, {
        'set-cookie': `${USER_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
      })
      return true
    }

    if (pathname === '/api/account/hosts') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      if (method === 'GET') {
        const user = accountStore.getUserByEmail(email)
        sendJson(res, 200, {
          ok: true,
          email,
          slug: user?.slug || '',
          hosts: describeHosts(email, effectivePublicUrl),
          gatewayUrl: effectivePublicUrl,
        })
        return true
      }
      if (method === 'POST') {
        let body
        try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
        const r = accountStore.createHost({
          email,
          label: body.label || body.deviceLabel,
          deviceKey: body.deviceKey,
          agentType: body.agentType,
          reqOrigin: effectivePublicUrl,
        })
        if (r.ok) {
          r.host = { ...r.host, online: false, agentConns: 0, entryUrl: buildEntryUrl(r.host.hostId, effectivePublicUrl) }
          if (accountTicketSecret) r.accountTicketSecret = accountTicketSecret
        }
        sendJson(res, r.status || (r.ok ? 201 : 400), r)
        return true
      }
      sendJson(res, 405, { ok: false, error: 'method_not_allowed' })
      return true
    }

    // 幂等按 Agent / deviceKey 登记节点（供已登录会话在 Agent 上线时动态分配 remoteN）
    if (method === 'POST' && pathname === '/api/account/hosts/enroll') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = accountStore.enrollDeviceHost({
        email,
        deviceKey: body.deviceKey,
        deviceLabel: body.deviceLabel || body.label,
        agentType: body.agentType,
        isHostOnline: (hid) => (rooms.get(hid)?.allAgents?.size || 0) > 0,
        reqOrigin: effectivePublicUrl,
      })
      if (r.ok) {
        if (r.rotated) rooms.get(r.hostId)?.kickAll('host secret rotated')
        r.host = { ...r.host, online: false, agentConns: 0, entryUrl: buildEntryUrl(r.host.hostId, effectivePublicUrl) }
        if (accountTicketSecret) r.accountTicketSecret = accountTicketSecret
      }
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    // 允许账号删除名下任意已分配设备/Agent 槽位（含最后一台与 remote1）
    if (method === 'POST' && pathname === '/api/account/hosts/delete') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = accountStore.deleteHost({ email, hostId: body.hostId, reqOrigin: effectivePublicUrl })
      if (r.ok) {
        rooms.get(r.hostId)?.kickAll('host deleted')
        hostLinks.delete(r.hostId)
        r.hosts = describeHosts(email, effectivePublicUrl)
      }
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    if (method === 'POST' && pathname === '/api/account/hosts/rename') {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const r = accountStore.renameHost({ email, hostId: body.hostId, label: body.label })
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    if (method === 'POST' && (pathname === '/api/account/hosts/revoke' || pathname === '/api/account/hosts/rotate')) {
      const email = currentUserEmail(req)
      if (!email) {
        sendJson(res, 401, { ok: false, error: 'account_session_required', message: '请先登录账号' })
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }), true }
      const hostId = String(body.hostId || '').toLowerCase()
      const r = pathname.endsWith('/revoke')
        ? accountStore.revokeHost({ email, hostId })
        : accountStore.rotateHostSecret({ email, hostId })
      if (r.ok) {
        rooms.get(hostId)?.kickAll(pathname.endsWith('/revoke') ? 'host revoked' : 'host secret rotated')
      }
      sendJson(res, r.status || (r.ok ? 200 : 400), r)
      return true
    }

    return false
  }

  async function handleAdminRoutes(req, res, url) {
    const { pathname } = url
    const method = req.method || 'GET'
    const remoteIp = extractClientIp(req, trustedProxySet)
    const origin = requestOrigin(req)
    const effectivePublicUrl = publicUrl || origin
    const secHeaders = {
      'x-frame-options': 'DENY',
      'x-robots-tag': 'noindex, nofollow',
    }

    // 前置 IP 封禁拦截：已被封禁的 IP 禁止访问管理面板与所有管理接口
    const bannedRec = accountStore.isAdminIpBanned(remoteIp)
    if (bannedRec) {
      if (pathname.startsWith('/api/')) {
        sendJson(res, 403, { ok: false, error: 'ip_banned', banned: true, ip: bannedRec.ip, failures: bannedRec.failures, bannedAt: bannedRec.bannedAt, message: '当前 IP 因多次管理员密码尝试错误已被封禁' }, secHeaders)
      } else {
        sendHtml(res, 403, '<!doctype html><meta charset="utf-8"><title>403 Forbidden</title><body style="font-family:system-ui;background:#0b101b;color:#f1f5f9;display:grid;place-items:center;min-height:100vh;margin:0"><div style="max-width:440px;padding:28px;border:1px solid #7f1d1d;border-radius:16px;background:#131b2b"><h2 style="color:#f87171">访问已被拒绝 (IP 已封禁)</h2><p style="color:#94a3b8">当前 IP 因管理员密码连续错误达到上限已被封禁。</p></div></body>', secHeaders)
      }
      return true
    }

    if (method === 'GET' && (pathname === '/' || pathname === '/admin' || pathname === '/admin/')) {
      sendHtml(res, 200, renderAdminPage({ publicUrl: effectivePublicUrl, authenticated: isAdminAuthed(req) }), secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/login') {
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json', message: '请求格式错误' }, secHeaders), true }
      if (!accountStore.verifyAdminPassword(body.password)) {
        const fail = accountStore.recordAdminLoginFailure(remoteIp)
        if (fail.banned) {
          sendJson(res, 403, {
            ok: false,
            error: 'ip_banned',
            banned: true,
            failures: fail.failures,
            remaining: 0,
            message: `管理员密码连续错误 ${fail.failures} 次，当前 IP 已被封禁`,
          }, secHeaders)
          return true
        }
        sendJson(res, 401, {
          ok: false,
          error: 'invalid_admin_password',
          failures: fail.failures,
          remaining: fail.remaining,
          message: `管理员密码错误（还可尝试 ${fail.remaining} 次，连续错误 ${fail.maxFailures} 次将封禁 IP）`,
        }, secHeaders)
        return true
      }
      accountStore.clearAdminLoginFailures(remoteIp)
      accountStore.recordEvent('admin_login_ok', { ip: remoteIp })
      const token = accountStore.issueAdminCookieToken()
      const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
      sendJson(res, 200, { ok: true }, {
        ...secHeaders,
        'set-cookie': `${ADMIN_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${secureAttr}`,
      })
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/logout') {
      const secureAttr = isHttpsRequest(req) ? '; Secure' : ''
      sendJson(res, 200, { ok: true }, {
        ...secHeaders,
        'set-cookie': `${ADMIN_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureAttr}`,
      })
      return true
    }

    if (method === 'GET' && pathname === '/api/admin/overview') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      sendJson(res, 200, accountStore.buildAdminOverview(rooms, effectivePublicUrl), secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/user/toggle') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }, secHeaders), true }
      const user = accountStore.setUserDisabled(body.slug || body.email, Boolean(body.disabled))
      if (!user) {
        sendJson(res, 404, { ok: false, error: 'user_not_found' }, secHeaders)
        return true
      }
      if (user.disabled) {
        kickUserHosts(user.email, 'account disabled by admin')
      }
      sendJson(res, 200, { ok: true, slug: user.slug, disabled: user.disabled }, secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/user/kick') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }, secHeaders), true }
      const slug = String(body.slug || '').trim().toLowerCase()
      const target = accountStore.getUserBySlug(slug)
      if (target) {
        kickUserHosts(target.email, 'kicked by admin')
      } else {
        rooms.get(slug)?.kickAll('kicked by admin')
      }
      accountStore.recordEvent('admin_kick', { slug, ip: remoteIp })
      sendJson(res, 200, { ok: true, slug }, secHeaders)
      return true
    }

    if (method === 'GET' && pathname === '/api/admin/bans') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      sendJson(res, 200, { ok: true, maxFailures: accountStore.adminMaxFailures, bans: accountStore.listAdminBans() }, secHeaders)
      return true
    }

    if (method === 'POST' && pathname === '/api/admin/bans/unban') {
      if (!isAdminAuthed(req)) {
        sendJson(res, 401, { ok: false, error: 'admin_auth_required' }, secHeaders)
        return true
      }
      let body
      try { body = await readJsonBody(req) } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }, secHeaders), true }
      const targetIp = String(body.ip || '').trim()
      if (!targetIp) {
        sendJson(res, 400, { ok: false, error: 'ip_required' }, secHeaders)
        return true
      }
      const removed = accountStore.unbanAdminIp(targetIp)
      sendJson(res, 200, { ok: true, ip: targetIp, removed, bans: accountStore.listAdminBans() }, secHeaders)
      return true
    }

    return false
  }

  const handleLatencyProbe = (req, res) => {
    const headers = {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store, no-cache, must-revalidate',
      pragma: 'no-cache',
      expires: '0',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, OPTIONS',
      'access-control-allow-headers': 'Accept, Content-Type',
      'access-control-max-age': '600',
      'timing-allow-origin': '*',
      vary: 'Origin',
    }
    if (req.method === 'OPTIONS') {
      res.writeHead(204, headers)
      res.end()
      return
    }
    if (req.method !== 'GET') {
      sendJson(res, 405, { ok: false, error: 'method_not_allowed' }, { ...headers, allow: 'GET, OPTIONS' })
      return
    }

    const now = Date.now()
    if (now - latencySweepAt >= 60_000) {
      for (const [key, bucket] of latencyRateBuckets) {
        if (now - bucket.lastSeenAt > LATENCY_RATE_TTL_MS) latencyRateBuckets.delete(key)
      }
      latencySweepAt = now
    }
    const ip = extractClientIp(req, trustedProxySet) || 'unknown'
    let bucket = latencyRateBuckets.get(ip)
    if (!bucket) {
      bucket = { tokens: LATENCY_RATE_CAPACITY, updatedAt: now, lastSeenAt: now }
      latencyRateBuckets.set(ip, bucket)
    }
    bucket.tokens = Math.min(
      LATENCY_RATE_CAPACITY,
      bucket.tokens + Math.max(0, now - bucket.updatedAt) / 1000 * LATENCY_RATE_REFILL_PER_SEC,
    )
    bucket.updatedAt = now
    bucket.lastSeenAt = now
    if (bucket.tokens < 1) {
      const retryAfter = Math.max(1, Math.ceil((1 - bucket.tokens) / LATENCY_RATE_REFILL_PER_SEC))
      sendJson(res, 429, { ok: false, error: 'rate_limited', retryAfterSec: retryAfter }, {
        ...headers,
        'retry-after': String(retryAfter),
      })
      return
    }
    bucket.tokens -= 1
    const requestId = randomUUID()
    sendJson(res, 200, {
      ok: true,
      serverTime: new Date().toISOString(),
      requestId,
    }, { ...headers, 'x-request-id': requestId })
  }

  const webrtcSignals = new Map()
  const pruneWebrtcSignals = () => {
    const cutoff = Date.now() - 60_000
    for (const [k, list] of webrtcSignals.entries()) {
      const kept = list.filter((item) => item && item.ts >= cutoff)
      if (kept.length === 0) webrtcSignals.delete(k)
      else webrtcSignals.set(k, kept)
    }
  }
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://hub.invalid')
    if (url.pathname === '/api/latency') {
      handleLatencyProbe(req, res)
      return
    }
    if (url.pathname.startsWith('/api/v1/routing/hosts/') && req.method === 'GET') {
      const hostId = decodeURIComponent(url.pathname.slice('/api/v1/routing/hosts/'.length)).trim()
      if (!hostId) return sendJson(res, 400, { ok: false, error: 'missing_host_id' })
      const reqHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase()
      const allowedHosts = new Set(['quaybot.cc.cd','quay.us.ci','quay.bot.cd','quay.new.tg','quay.ccwu.cc','quay.kz.ci','quay.xyz.ci','quay.pc.ci','quay.nl0.net'])
      const base = allowedHosts.has(reqHost) ? `https://${reqHost}` : String(publicUrl || 'https://quaybot.cc.cd').replace(/\/+$/, '')
      const fallbacks = [
        'https://quay.us.ci',
        'https://quay.bot.cd',
        'https://quay.new.tg',
        'https://quay.ccwu.cc',
        'https://quay.kz.ci',
        'https://quay.xyz.ci',
        'https://quay.pc.ci',
        'https://quay.nl0.net',
      ]
      const turnUrls = String(process.env.DSH_TURN_URLS || '').split(',').map((s) => s.trim()).filter(Boolean)
      const turnAvailable = Boolean(process.env.DSH_TURN_SECRET && turnUrls.length > 0)
      return sendJson(res, 200, {
        ok: true,
        hostId,
        gatewayId: 'self',
        apiUrl: base,
        wsUrl: `${base.replace(/^http/i, 'ws')}/ws/v1/connect`,
        fallbacks,
        turnAvailable,
        ttlMs: 300_000,
      }, { 'cache-control': 'no-store' })
    }
    if (url.pathname === '/ping' || url.pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      res.end('ok')
      return
    }
    if (url.pathname.startsWith('/agent/')) {
      return sendJson(res, 426, { error: 'expected_websocket' })
    }

    // ── 插件内嵌登录页（/auth）──
    // App 通道（/api/auth/app-*）本来就是给客户端用的，但浏览器页面曾被整条移除，
    // 导致插件 iframe 打开 /auth 只拿到 missing_host。这里恢复成同一套账号体系的服务端页面。
    if ((url.pathname === '/auth' || url.pathname === '/auth/') && (req.method === 'GET' || req.method === 'HEAD')) {
      const reqOrigin = publicUrl || `${isHttpsRequest(req) ? 'https' : 'http'}://${String(req.headers.host || 'dsh-hub.invalid')}`
      const isEmbed = url.searchParams.get('embed') === '1'
      const requestedParent = String(url.searchParams.get('parentOrigin') || '').trim()
      // postMessage 会把 hostId / agentSecret 交给内嵌方，因此来源必须可核验：
      // 只放行同源、publicUrl 同源与显式白名单（DSH_AUTH_EMBED_ALLOWED_ORIGINS）。
      if (isEmbed && requestedParent) {
        let sameOrigin = ''
        try { sameOrigin = new URL(reqOrigin).origin } catch { sameOrigin = '' }
        const allowedEmbedOrigins = new Set([sameOrigin, ...authEmbedAllowedOrigins].filter(Boolean))
        if (!allowedEmbedOrigins.has(requestedParent)) {
          sendHtml(res, 403, renderPluginAuthError('来源未授权，无法在此页面内嵌登录', 403), { 'cache-control': 'no-store' })
          return
        }
      }
      try {
        const html = renderPluginAuthPage({
          embed: isEmbed,
          theme: url.searchParams.get('theme') === 'light' ? 'light' : 'dark',
          parentOrigin: requestedParent,
          deviceKey: url.searchParams.get('deviceKey') || '',
          deviceLabel: url.searchParams.get('deviceLabel') || '',
          publicOrigin: reqOrigin,
          appGate: appGateToken(req),
          allowRegister: Boolean(appLoginKeyNormalized),
        })
        sendHtml(res, 200, html, { 'cache-control': 'no-store' })
      } catch (err) {
        logger?.warn?.(`dsh-gateway-hub auth page error: ${String(err?.message ?? err)}`)
        sendHtml(res, 500, renderPluginAuthError('登录页渲染失败，请稍后重试', 500))
      }
      return
    }

    // 主服务端口明确拒绝 /admin 与 /api/admin/*（管理面板仅在独立管理端口提供）
    if (
      url.pathname === '/admin'
      || url.pathname === '/admin/'
      || url.pathname.startsWith('/admin/')
      || url.pathname.startsWith('/api/admin/')
    ) {
      return sendJson(res, 404, { error: 'not_found' })
    }

    // 控制面路由仅保留 bot 账号 API（浏览器页面已全部移除）。
    // 兼容带设备路径前缀的访问（/<account>/remoteN/api/auth/...）：浏览器可能残留 host cookie/前缀导致
    // GitHub 授权请求被误判到设备通道（e2e_strict_required）。这里剥掉前缀后按控制面处理。
    let controlUrl = url
    let authPath = url.pathname
    const segs = authPath.split('/')
    if (segs[1] && isValidHostId(segs[1])) {
      const stripLen = (segs[2] && DEVICE_SEGMENT_RE.test(segs[2])) ? 3 : 2
      const candidate = '/' + segs.slice(stripLen).join('/')
      if (
        candidate.startsWith('/api/auth/')
        || candidate.startsWith('/api/account/')
        || candidate === '/auth/github/callback'
      ) {
        authPath = candidate
        controlUrl = new URL(url.toString())
        controlUrl.pathname = candidate
      }
    }
    if (
      authPath.startsWith('/api/auth/')
      || authPath.startsWith('/api/account/')
      || authPath === '/auth/github/callback'
      || authPath === '/api/v1/turn/credentials'
      || authPath === '/api/v1/webrtc/signal'
    ) {
      handleControlRoutes(req, res, controlUrl).then((handled) => {
        if (!handled) sendJson(res, 404, { error: 'not_found' })
      }).catch((err) => {
        logger?.warn?.(`dsh-gateway-hub control route error: ${String(err?.message ?? err)}`)
        sendJson(res, 500, { ok: false, error: 'internal_error', message: '服务内部错误' })
      })
      return
    }

    const resolved = resolveInboundHost(req, url, {
      resolveHostId: (id) => accountStore.findHostByHostId(id)?.host?.hostId || '',
    })
    if (!resolved) {
      // bot 网关不提供任何浏览器页面：无 host 只返回 JSON，不渲染落地页/登录页
      return sendJson(res, 404, { error: 'missing_host', hint: 'use your dedicated /<slug>/remoteN link' })
    }

    const acct = accountStore.getUserBySlug(resolved.hostId)
    if (acct?.disabled) {
      return sendJson(res, 403, { error: 'account_disabled', hostId: resolved.hostId })
    }

    const room = getRoom(resolved.hostId)
    const upstreamPath = stripHostPrefixPath(url.pathname, resolved.stripPrefix)
    room.handleHttp(req, res, url, {
      upstreamPath,
      setHostCookie: resolved.setHostCookie,
    }).catch((err) => {
      logger?.warn?.(`dsh-gateway-hub http error: ${String(err?.message ?? err)}`)
      sendJson(res, 502, { error: 'gateway_error' })
    })
  })

  server.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url || '/', 'http://hub.invalid')

    // 1) Agent 反向注册通道：wss://<hub>/agent/<hostId>
    if (url.pathname.startsWith('/agent/')) {
      let hostId = ''
      try { hostId = decodeURIComponent(url.pathname.slice('/agent/'.length)) } catch {}
      hostId = hostId.replace(/\/+$/, '').slice(0, 96)
      if (isValidHostId(hostId)) {
        hostId = accountStore.findHostByHostId(hostId)?.host?.hostId || hostId
      }
      if (!isValidHostId(hostId)) {
        socket.end('HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n{"error":"bad_host_id"}')
        return
      }
      const secret = String(req.headers['x-agent-secret'] || url.searchParams.get('secret') || '')
      if (secret.length < 16 || secret.length > 256) {
        socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{"error":"agent_secret_required"}')
        return
      }

      if (requireAccount) {
        const authCheck = accountStore.verifyAgentCredentials(hostId, secret)
        if (!authCheck.ok) {
          socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"${authCheck.error}"}`)
          return
        }
      } else {
        const acct = accountStore.getUserBySlug(hostId)
        if (acct) {
          const authCheck = accountStore.verifyAgentCredentials(hostId, secret)
          if (!authCheck.ok) {
            socket.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"${authCheck.error}"}`)
            return
          }
        } else if (!store.verifyOrBind(hostId, secret)) {
          socket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"agent_secret_mismatch"}')
          return
        }
      }

      const lane = normalizeAgentLane(req.headers['x-agent-lane'])
      const protoVer = Number(req.headers['x-agent-proto'] || 1) >= 2 ? 2 : 1
      const capabilities = String(req.headers['x-agent-capabilities'] || '')
        .split(',').map((item) => item.trim()).filter(Boolean)
      const agentType = normalizeAgentType(req.headers['x-agent-type'] || '')
      const rawE2e = String(req.headers['x-agent-e2e'] || req.headers['x-dsh-e2e-mode'] || '').toLowerCase()
      const e2eMode = rawE2e === 'strict' ? 'strict' : 'optional'
      const agentWs = acceptUpgradeWithExtraHeaders(req, socket, head, { maxPayload: 64 * 1024 * 1024 })
      if (!agentWs) return
      const room = getRoom(hostId)
      const hostIp = extractClientIp(req, trustedProxySet)
      room.addAgent(agentWs, { lane, protoVer, e2eMode, capabilities, agentType, ip: hostIp })
      logger?.info?.(`dsh-gateway-hub: agent connected host=${hostId} lane=${lane} type=${agentType || 'unknown'} proto=v${protoVer} e2e=${e2eMode} ip=${hostIp}`)
      return
    }

    // 2) 客户端入站 WS（如 /__dsh/ws）
    const resolved = resolveInboundHost(req, url, {
      resolveHostId: (id) => accountStore.findHostByHostId(id)?.host?.hostId || '',
    })
    if (!resolved) {
      socket.end('HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{"error":"missing_host"}')
      return
    }
    const acct = accountStore.getUserBySlug(resolved.hostId)
    if (acct?.disabled) {
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"account_disabled"}')
      return
    }
    const room = getRoom(resolved.hostId)
    const upstreamPath = stripHostPrefixPath(url.pathname, resolved.stripPrefix)
    room.handleClientWsUpgrade(req, socket, head, url, {
      upstreamPath,
      setHostCookie: resolved.setHostCookie,
    })
  })

  // HTTP 传输层低延迟与持久连接调优：复用反代 keep-alive 连接，关闭 Nagle，不截断长流式请求
  server.keepAliveTimeout = 65_000
  server.headersTimeout = 66_000
  server.requestTimeout = 0
  server.on('connection', (sock) => {
    sock.setNoDelay?.(true)
    sock.setKeepAlive?.(true, 15_000)
  })

  // 共享低开销保活巡检（每 15s）：原生 WS ping 保活 + 回收半开僵尸 Agent
  const livenessTimer = setInterval(() => {
    const now = Date.now()
    for (const room of rooms.values()) {
      room.sweepLiveness(now)
    }
  }, AGENT_PING_IDLE_MS)
  livenessTimer.unref?.()

  const adminEnabled = adminPort !== null && adminPort !== undefined && adminPort !== '' && Number.isInteger(Number(adminPort)) && Number(adminPort) >= 0
  const adminServer = adminEnabled
    ? http.createServer((req, res) => {
        const url = new URL(req.url || '/', 'http://admin.invalid')
        handleAdminRoutes(req, res, url).then((handled) => {
          if (!handled) sendJson(res, 404, { error: 'not_found' })
        }).catch((err) => {
          logger?.warn?.(`dsh-gateway-hub admin route error: ${String(err?.message ?? err)}`)
          sendJson(res, 500, { ok: false, error: 'internal_error', message: '服务内部错误' })
        })
      })
    : null

  return {
    server,
    adminServer,
    rooms,
    accountStore,
    async listen() {
      const mainAddr = await new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(port, host, () => {
          server.removeListener('error', reject)
          resolve(server.address())
        })
      })
      let adminAddr = null
      if (adminServer) {
        adminAddr = await new Promise((resolve, reject) => {
          adminServer.once('error', reject)
          adminServer.listen(Number(adminPort), adminHost, () => {
            adminServer.removeListener('error', reject)
            resolve(adminServer.address())
          })
        })
      }
      return { ...mainAddr, adminAddress: adminAddr }
    },
    close() {
      return new Promise((resolve) => {
        clearInterval(livenessTimer)
        for (const room of rooms.values()) {
          for (const a of [...room.allAgents]) {
            try { a.ws.close(1001, 'server shutdown') } catch {}
          }
          for (const c of [...room.clients.values()]) {
            try { c.ws.close(1001, 'server shutdown') } catch {}
          }
        }
        accountStore.flushTelemetry()
        accountStore.close?.()
        const closeOne = (srv) => new Promise((done) => {
          if (!srv) return done()
          try { srv.closeIdleConnections?.() } catch {}
          try { srv.closeAllConnections?.() } catch {}
          srv.close(() => done())
        })
        Promise.all([closeOne(server), closeOne(adminServer)]).then(() => resolve())
      })
    },
    describe() {
      let onlineHosts = 0
      let agentConns = 0
      for (const r of rooms.values()) {
        if (r.allAgents.size > 0) onlineHosts += 1
        agentConns += r.allAgents.size
      }
      return {
        host,
        port: server.address()?.port ?? port,
        adminHost: adminServer ? adminHost : null,
        adminPort: adminServer ? (adminServer.address()?.port ?? Number(adminPort)) : null,
        adminBannedIps: accountStore.listAdminBans().length,
        onlineHosts,
        agentConns,
        registeredUsers: accountStore.usersByEmail.size,
      }
    },
  }
}

// 独立启动入口：`node src/gateway-server.mjs`
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const host = process.env.DSH_GATEWAY_HOST || '127.0.0.1'
  const port = Number(process.env.DSH_GATEWAY_PORT || 44692)
  const adminHost = process.env.DSH_ADMIN_HOST || host
  const rawAdminPort = process.env.DSH_ADMIN_PORT
  const adminPort = rawAdminPort === 'off' || rawAdminPort === 'false' || rawAdminPort === 'none'
    ? null
    : Number(rawAdminPort || 44693)
  const adminMaxFailures = Math.max(1, Number(process.env.DSH_ADMIN_MAX_FAILURES || 5))
  const maxHostsPerAccount = Math.max(1, Math.min(999, Number(process.env.DSH_MAX_HOSTS_PER_ACCOUNT || 50)))
  const dataDir = process.env.DSH_GATEWAY_DATA_DIR || join(homedir(), '.dsh-gateway-hub')
  const publicUrl = process.env.DSH_GATEWAY_PUBLIC_URL || ''
  const clientUrlTemplate = process.env.DSH_GATEWAY_CLIENT_URL || ''
  const requireAccount = process.env.DSH_GATEWAY_REQUIRE_ACCOUNT !== '0'
    && process.env.DSH_GATEWAY_REQUIRE_ACCOUNT !== 'false'
  const randomSlug = process.env.DSH_GATEWAY_RANDOM_SLUG === '1'
    || process.env.DSH_GATEWAY_RANDOM_SLUG === 'true'
  const blindRelayOnly = process.env.DSH_BLIND_RELAY_ONLY === '1'
    || process.env.DSH_BLIND_RELAY_ONLY === 'true'
  const trustedProxyIps = process.env.DSH_TRUSTED_PROXIES !== undefined
    ? process.env.DSH_TRUSTED_PROXIES.split(',').map((s) => s.trim()).filter(Boolean)
    : ['127.0.0.1', '::1']
  // 插件内嵌登录页（/auth）允许的父页面来源：同源与 publicUrl 之外，再放行这里列出的独立客户端域。
  const authEmbedAllowedOrigins = parseOriginList(process.env.DSH_AUTH_EMBED_ALLOWED_ORIGINS || '')
  const corsAllowedOrigins = parseOriginList(process.env.DSH_CORS_ALLOWED_ORIGINS || '')
  const smtp = process.env.DSH_SMTP_USER && process.env.DSH_SMTP_PASS
    ? {
        host: process.env.DSH_SMTP_HOST || 'smtp.gmail.com',
        port: Number(process.env.DSH_SMTP_PORT || 465),
        secure: process.env.DSH_SMTP_SECURE === undefined || process.env.DSH_SMTP_SECURE === ''
          ? null
          : process.env.DSH_SMTP_SECURE === 'true' || process.env.DSH_SMTP_SECURE === '1',
        user: process.env.DSH_SMTP_USER,
        pass: process.env.DSH_SMTP_PASS,
        from: process.env.DSH_SMTP_FROM || process.env.DSH_SMTP_USER,
        fromName: process.env.DSH_SMTP_FROM_NAME || 'Quay',
        tlsServerName: process.env.DSH_SMTP_TLS_SERVERNAME || '',
        timeoutMs: Math.max(3_000, Number(process.env.DSH_SMTP_TIMEOUT_MS || 30_000)),
      }
    : null
  const turnstileSitekey = process.env.DSH_TURNSTILE_SITEKEY || ''
  const turnstileSecret = process.env.DSH_TURNSTILE_SECRET || ''
  const githubClientId = process.env.DSH_GITHUB_CLIENT_ID || ''
  const githubClientSecret = process.env.DSH_GITHUB_CLIENT_SECRET || ''
  const githubCallbackUrl = process.env.DSH_GITHUB_CALLBACK_URL || ''
  const adminPassword = process.env.DSH_ADMIN_PASSWORD || ''
  const sessionSecret = process.env.DSH_HUB_SESSION_SECRET || ''
  const accountTicketSecret = process.env.DSH_ACCOUNT_TICKET_SECRET || ''
  const appLoginKey = process.env.DSH_APP_LOGIN_KEY || ''
  const appLoginMaxFailures = Math.max(1, Number(process.env.DSH_APP_LOGIN_MAX_FAILURES || 5))
  const sendCodeLimits = {
    ipMax: Number(process.env.DSH_SEND_CODE_IP_MAX || 8),
    ipWindowMs: Number(process.env.DSH_SEND_CODE_IP_WINDOW_MS || 10 * 60 * 1000),
    emailMax: Number(process.env.DSH_SEND_CODE_EMAIL_MAX || 5),
    emailWindowMs: Number(process.env.DSH_SEND_CODE_EMAIL_WINDOW_MS || 60 * 60 * 1000),
    globalMax: Number(process.env.DSH_SEND_CODE_GLOBAL_MAX || 200),
    globalWindowMs: Number(process.env.DSH_SEND_CODE_GLOBAL_WINDOW_MS || 60 * 60 * 1000),
  }

  const hub = createGatewayServer({
    host,
    port,
    adminHost,
    adminPort,
    adminMaxFailures,
    dataDir,
    publicUrl,
    clientUrlTemplate,
    requireAccount,
    randomSlug,
    blindRelayOnly,
    trustedProxyIps,
    authEmbedAllowedOrigins,
    corsAllowedOrigins,
    smtp,
    turnstileSitekey,
    turnstileSecret,
    githubClientId,
    githubClientSecret,
    githubCallbackUrl,
    adminPassword,
    sessionSecret,
    accountTicketSecret,
    maxHostsPerAccount,
    appLoginKey,
    appLoginMaxFailures,
    sendCodeLimits,
    logger: console,
  })
  hub.listen().then((addr) => {
    const adminInfo = addr.adminAddress
      ? `http://${addr.adminAddress.address}:${addr.adminAddress.port} (maxFailures=${adminMaxFailures})`
      : 'disabled'
    console.log(`[dsh-gateway-hub] listening on http://${addr.address}:${addr.port}, admin=${adminInfo} (dataDir=${dataDir}, requireAccount=${requireAccount}, randomSlug=${randomSlug}, blindRelayOnly=${blindRelayOnly}, smtp=${Boolean(smtp)}, appLogin=${Boolean(appLoginKey)})`)
  }).catch((err) => {
    console.error(`[dsh-gateway-hub] failed to start:`, err)
    process.exit(1)
  })
  const shutdown = () => {
    hub.close().finally(() => process.exit(0))
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}
