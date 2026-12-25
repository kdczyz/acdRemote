/**
 * acdRemote 账号认证与多 Agent 设备入驻模块（支持 9 域名容灾 + 私有中转隔离）。
 *
 * 设计要点：
 *   - 登录账号（邮箱 / 注册 / GitHub / Cookie）只建立账号会话，不再提前分配单个 remote；
 *   - 仅当本机某个 Agent（DSH / Antigravity / Codex / Hermes）实际在线时，才通过
 *     合法 deviceKey（严格匹配 /^[a-zA-Z0-9_-]{8,64}$/）按需幂等分配独立的 remoteN；
 *   - 兼容升级后的 relay-server（/api/account/hosts/enroll 与 /delete）以及旧版线上
 *     quaybot.cc.cd（自动回退到 /api/account/hosts + /api/account/host/ticket-secret）；
 *   - 兼容自建单节点 manual 模式与旧版 v1 identity 文件；
 *   - 读取/持久化 gateway-identity.json（0o600 原子写入）或注入的钥匙串保险库，
 *     绝不向前端回传 agentSecret / sessionCookie / accountTicketSecret。
 */
import os from 'node:os'
import { spawn } from 'node:child_process'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'
import { existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { fetchWithProxy } from './core/net-policy.mjs'
import { PRIMARY_RELAY_URL, buildRelayCandidateList, isBuiltInRelayUrl } from './core/relay-router.mjs'
import { writeJsonAtomic } from './core/util.mjs'

export const DEFAULT_GATEWAY_URL = PRIMARY_RELAY_URL
export const DEFAULT_APP_LOGIN_KEY = 'quaybot-native-app-2026-9f3a7c1d8e4b6a20'
export const AGENT_TYPES = Object.freeze(['dsh', 'antigravity', 'codex', 'hermes'])
export const AGENT_LABELS = Object.freeze({
  dsh: 'DSH',
  antigravity: 'Antigravity',
  codex: 'Codex',
  hermes: 'Hermes',
})
const VALID_AGENT_TYPE_SET = new Set(AGENT_TYPES)
const DEVICE_KEY_RE = /^[a-zA-Z0-9_-]{8,64}$/
const GITHUB_LOGIN_TIMEOUT_MS = 5 * 60 * 1000
const SESSION_COOKIE_NAME = 'dsh_hub_user'

export function normalizeAgentType(raw) {
  const clean = String(raw || '').trim().toLowerCase()
  return VALID_AGENT_TYPE_SET.has(clean) ? clean : ''
}

export function isValidDeviceKey(raw) {
  return DEVICE_KEY_RE.test(String(raw || '').trim())
}

function shortHashHex(text, len = 24) {
  return createHash('sha256').update(String(text || ''), 'utf8').digest('hex').slice(0, len)
}

/** 机器级合法 deviceKey（严格满足服务端 /^[a-zA-Z0-9_-]{8,64}$/ 校验）。 */
export function defaultDeviceKey(homeDir, hostname = os.hostname()) {
  return `acd-${shortHashHex(`${hostname}\0${homeDir}`, 24)}`
}

/** Agent 级稳定合法 deviceKey：同机同目录同 Agent 永远映射到同一个 remoteN。 */
export function agentDeviceKey(homeDir, agentType, hostname = os.hostname()) {
  const clean = normalizeAgentType(agentType)
  if (!clean) throw new Error(`不支持的 Agent 类型: ${agentType}`)
  return `acd-${clean}-${shortHashHex(`${hostname}\0${homeDir}\0${clean}`, 24)}`
}

export function identityFilePath(homeDir) {
  return join(homeDir, 'state', 'gateway-identity.json')
}

function normalizeRemoteEntry(agentType, raw = {}, fallbackGatewayUrl = DEFAULT_GATEWAY_URL) {
  const cleanType = normalizeAgentType(agentType || raw?.agentType)
  if (!cleanType || !raw || typeof raw !== 'object') return null
  const hostId = String(raw.hostId || '').trim()
  const secret = String(raw.secret || '').trim()
  if (!hostId || !secret) return null
  const base = normalizeGatewayBase(fallbackGatewayUrl)
  const publicUrl = String(raw.publicUrl || (base && hostId ? `${base}/${hostId}` : '')).trim()
  return {
    agentType: cleanType,
    hostId,
    secret,
    publicUrl,
    deviceKey: isValidDeviceKey(raw.deviceKey) ? String(raw.deviceKey).trim() : '',
    deviceName: String(raw.deviceName || raw.label || AGENT_LABELS[cleanType]).trim(),
    accountTicketSecret: String(raw.accountTicketSecret || '').trim(),
    updatedAt: Number(raw.updatedAt || Date.now()),
  }
}

function normalizeRemotes(rawRemotes, gatewayUrl = DEFAULT_GATEWAY_URL) {
  const out = {}
  if (!rawRemotes || typeof rawRemotes !== 'object') return out
  for (const [key, value] of Object.entries(rawRemotes)) {
    const entry = normalizeRemoteEntry(key, value, gatewayUrl)
    if (entry) out[entry.agentType] = entry
  }
  return out
}

export function isUsableIdentity(value) {
  if (!value || typeof value !== 'object') return false
  const gatewayUrl = String(value.gatewayUrl || '').trim()
  if (!gatewayUrl) return false
  // 兼容旧版 v1 / 自建 manual 模式
  if (String(value.hostId || '').trim() && String(value.secret || '').trim()) return true
  // v2 账号会话模式：只要存在会话 Cookie、邮箱或任意已分配 Agent remote 即视为有效
  if (value.version === 2 || value.kind === 'account') {
    const hasSession = Boolean(String(value.sessionCookie || '').trim())
    const hasRemotes = Boolean(value.remotes && typeof value.remotes === 'object' && Object.keys(value.remotes).length > 0)
    return hasSession || hasRemotes
  }
  return false
}

export function isAccountModeIdentity(identity) {
  if (!identity || typeof identity !== 'object') return false
  if (identity.authKind === 'manual' || identity.kind === 'manual') return false
  if (identity.version === 2 || identity.kind === 'account') {
    return Boolean(String(identity.sessionCookie || '').trim() || Object.keys(identity.remotes || {}).length > 0)
  }
  return false
}

/**
 * 默认的文件身份存储（CLI / 非桌面场景）。
 * 桌面端可注入自己的安全存储实现（例如 macOS 钥匙串保险库），
 * 这样核心运行时不需要依赖 Electron，同时账号凭据不会以明文落盘。
 */
export function createFileIdentityStore(homeDir) {
  return {
    kind: 'file',
    load() {
      const file = identityFilePath(homeDir)
      try {
        if (!existsSync(file)) return null
        const parsed = JSON.parse(readFileSync(file, 'utf8'))
        if (isUsableIdentity(parsed)) return parsed
      } catch {}
      return null
    },
    save(identity) {
      writeJsonAtomic(identityFilePath(homeDir), serializeIdentity(homeDir, identity))
    },
    clear() {
      try {
        const file = identityFilePath(homeDir)
        if (existsSync(file)) rmSync(file, { force: true })
      } catch {}
    },
  }
}

function serializeIdentity(homeDir, identity) {
  const gatewayUrl = normalizeGatewayBase(identity.gatewayUrl)
  const rawKey = String(identity.deviceKey || '').trim()
  const deviceKey = isValidDeviceKey(rawKey) ? rawKey : defaultDeviceKey(homeDir)
  const isManual = identity.authKind === 'manual' || identity.kind === 'manual'
  const isAccountV2 = !isManual && (
    identity.version === 2
    || identity.kind === 'account'
    || Boolean(String(identity.sessionCookie || '').trim())
    || (identity.remotes && typeof identity.remotes === 'object')
  )
  if (isAccountV2) {
    return {
      version: 2,
      kind: 'account',
      gatewayUrl,
      email: String(identity.email || '').trim(),
      slug: String(identity.slug || '').trim().toLowerCase(),
      sessionCookie: String(identity.sessionCookie || '').trim(),
      accountTicketSecret: String(identity.accountTicketSecret || '').trim(),
      deviceName: String(identity.deviceName || os.hostname()).trim(),
      deviceKey,
      authKind: String(identity.authKind || 'account'),
      remotes: normalizeRemotes(identity.remotes, gatewayUrl),
      // 保留可选的单节点兼容字段（例如旧版线上 GitHub OAuth 尚未支持 purpose=session）
      hostId: String(identity.hostId || '').trim(),
      secret: String(identity.secret || '').trim(),
      updatedAt: Number(identity.updatedAt || Date.now()),
    }
  }
  return {
    version: 1,
    kind: 'manual',
    gatewayUrl,
    email: String(identity.email || '').trim(),
    hostId: String(identity.hostId || '').trim(),
    secret: String(identity.secret || '').trim(),
    accountTicketSecret: String(identity.accountTicketSecret || '').trim(),
    deviceName: String(identity.deviceName || os.hostname()).trim(),
    deviceKey,
    authKind: String(identity.authKind || 'manual'),
    updatedAt: Number(identity.updatedAt || Date.now()),
  }
}

function effectiveIdentityStore(homeDir, identityStore) {
  return identityStore || createFileIdentityStore(homeDir)
}

export function loadIdentity(homeDir, identityStore = null) {
  const store = effectiveIdentityStore(homeDir, identityStore)
  try {
    const parsed = store.load()
    if (isUsableIdentity(parsed)) return parsed
  } catch {}
  return null
}

export function saveIdentity(homeDir, identity, identityStore = null) {
  const store = effectiveIdentityStore(homeDir, identityStore)
  const serialized = serializeIdentity(homeDir, identity)
  store.save(serialized)
  return serialized
}

export function clearIdentity(homeDir, identityStore = null) {
  try {
    effectiveIdentityStore(homeDir, identityStore).clear()
  } catch {}
}

/** 脱敏后的账号视图（永不暴露 agentSecret / sessionCookie / accountTicketSecret）。 */
export function publicIdentityView(identity) {
  if (!identity) {
    return {
      loggedIn: false,
      mode: 'none',
      gatewayUrl: DEFAULT_GATEWAY_URL,
      email: '',
      slug: '',
      hostId: '',
      deviceName: os.hostname(),
      authKind: '',
      hasSessionCookie: false,
      hasTicketSecret: false,
      isOfficialRelay: true,
      remotes: {},
      remoteCount: 0,
    }
  }
  const gatewayUrl = normalizeGatewayBase(identity.gatewayUrl)
  const isManual = identity.authKind === 'manual' || identity.kind === 'manual'
  const remotes = {}
  let anyRemoteTicket = false
  if (identity.remotes && typeof identity.remotes === 'object') {
    for (const type of AGENT_TYPES) {
      const entry = identity.remotes[type]
      if (!entry || !entry.hostId) continue
      if (entry.accountTicketSecret) anyRemoteTicket = true
      remotes[type] = {
        agentType: type,
        label: AGENT_LABELS[type],
        hostId: String(entry.hostId),
        publicUrl: String(entry.publicUrl || `${gatewayUrl}/${entry.hostId}`),
        deviceName: String(entry.deviceName || `${identity.deviceName || os.hostname()} · ${AGENT_LABELS[type]}`),
        deviceKey: String(entry.deviceKey || ''),
        updatedAt: Number(entry.updatedAt || 0),
      }
    }
  }
  const remoteKeys = Object.keys(remotes)
  const hasSessionCookie = Boolean(String(identity.sessionCookie || '').trim())
  const hasLegacySingle = Boolean(String(identity.hostId || '').trim() && String(identity.secret || '').trim())
  const mode = isManual
    ? 'manual'
    : (hasSessionCookie || remoteKeys.length > 0 || identity.version === 2 || identity.kind === 'account') && !(hasLegacySingle && !hasSessionCookie && remoteKeys.length === 0)
      ? 'account'
      : 'legacy'
  const firstRemoteHostId = remoteKeys.length > 0 ? remotes[remoteKeys[0]].hostId : ''
  const hostId = String(identity.hostId || firstRemoteHostId || '')
  return {
    loggedIn: isUsableIdentity(identity),
    mode,
    gatewayUrl,
    email: String(identity.email || ''),
    slug: String(identity.slug || ''),
    hostId,
    deviceName: String(identity.deviceName || os.hostname()),
    authKind: String(identity.authKind || (isManual ? 'manual' : 'account')),
    hasSessionCookie,
    hasTicketSecret: Boolean(identity.accountTicketSecret || anyRemoteTicket),
    isOfficialRelay: isBuiltInRelayUrl(gatewayUrl),
    remotes,
    remoteCount: remoteKeys.length,
    updatedAt: Number(identity.updatedAt || 0),
  }
}

function normalizeGatewayBase(gatewayUrl) {
  return String(gatewayUrl || DEFAULT_GATEWAY_URL).trim().replace(/\/+$/u, '')
}

function extractCookieFromHeaders(headers, cookieName = SESSION_COOKIE_NAME) {
  if (!headers) return ''
  let list = []
  try {
    if (typeof headers.getSetCookie === 'function') list = headers.getSetCookie()
  } catch {}
  if (!Array.isArray(list) || list.length === 0) {
    const raw = headers.get?.('set-cookie') || ''
    if (raw) list = raw.split(/,(?=\s*[^;=,\s]+=)/u)
  }
  const prefix = `${cookieName}=`
  for (const line of list) {
    const pair = String(line || '').split(';')[0]?.trim() || ''
    if (pair.startsWith(prefix)) {
      const val = pair.slice(prefix.length).trim()
      if (val) return `${cookieName}=${val}`
    }
  }
  return ''
}

function normalizeCookieHeader(rawCookie) {
  const raw = String(rawCookie || '').trim()
  if (!raw) return ''
  return raw.includes('=') ? raw : `${SESSION_COOKIE_NAME}=${raw}`
}

async function requestJsonWithFailover(gatewayUrl, { method = 'POST', path, body = null, headers = {}, allowFailover = true } = {}) {
  const base = normalizeGatewayBase(gatewayUrl)
  const candidates = allowFailover ? buildRelayCandidateList(base) : [base]
  let lastError = null
  for (let i = 0; i < candidates.length; i += 1) {
    const candidate = candidates[i]
    const url = `${candidate}${path}`
    try {
      const resp = await fetchWithProxy(url, {
        method,
        headers: {
          ...(body !== null ? { 'content-type': 'application/json' } : {}),
          accept: 'application/json',
          'user-agent': 'acdRemote',
          ...headers,
        },
        ...(body !== null ? { body: JSON.stringify(body) } : {}),
        timeoutMs: 10_000,
      })
      const text = await resp.text()
      let data = {}
      try { data = JSON.parse(text) } catch {}
      const sessionCookie = extractCookieFromHeaders(resp.headers, SESSION_COOKIE_NAME)
      if (resp.status >= 502 && i < candidates.length - 1) {
        lastError = new Error(`HTTP ${resp.status} (${candidate})`)
        continue
      }
      return { ok: resp.ok, status: resp.status, data, baseUrl: candidate, sessionCookie }
    } catch (err) {
      lastError = err
    }
  }
  throw lastError || new Error('所有中继域名均不可达')
}

async function postJsonWithFailover(gatewayUrl, path, bodyObj, extraHeaders = {}) {
  return requestJsonWithFailover(gatewayUrl, { method: 'POST', path, body: bodyObj, headers: extraHeaders })
}

function appKeyHeaders(appKey = '') {
  const key = String(appKey || process.env.DSH_APP_LOGIN_KEY || DEFAULT_APP_LOGIN_KEY).trim()
  return key ? { 'x-quaybot-app-key': key } : {}
}

function safeEqualText(a, b) {
  const left = Buffer.from(String(a || ''), 'utf8')
  const right = Buffer.from(String(b || ''), 'utf8')
  return left.length === right.length && left.length > 0 && timingSafeEqual(left, right)
}

function openSystemBrowser(url) {
  return new Promise((resolve, reject) => {
    let command
    let args
    if (process.platform === 'darwin') {
      command = 'open'
      args = [url]
    } else if (process.platform === 'win32') {
      command = 'cmd'
      args = ['/c', 'start', '', url]
    } else {
      command = 'xdg-open'
      args = [url]
    }
    const child = spawn(command, args, { stdio: 'ignore', detached: true, windowsHide: true })
    child.once('error', reject)
    child.unref()
    resolve()
  })
}

function githubCallbackPage(success, detail = '') {
  const title = success ? 'GitHub 授权成功' : 'GitHub 授权未完成'
  const message = success
    ? '请返回 acdRemote，登录会在几秒内自动完成。'
    : detail
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0f1115;color:#e8eaed;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px;text-align:center}p{color:#b7bdc6;line-height:1.6}</style></head>
<body><div><div style="font-size:42px">${success ? '✅' : '⚠️'}</div><h2>${title}</h2><p>${message}</p></div></body></html>`
}

/**
 * 临时本地回调服务：只监听 127.0.0.1 随机端口，并用一次性 nonce 校验来源。
 * OAuth 票据只经浏览器重定向交给我们，不写入日志。
 */
async function openGitHubCallbackServer({ nonce, timeoutMs, signal }) {
  let server
  let timer = null
  let settled = false
  let resolveTicket
  let rejectTicket
  let onAbort = null
  const ticketPromise = new Promise((resolve, reject) => {
    resolveTicket = resolve
    rejectTicket = reject
  })
  // 防止在等待 start 请求或拉起浏览器前被取消/超时时触发 unhandledRejection。
  ticketPromise.catch(() => {})

  const cleanup = () => {
    if (timer) clearTimeout(timer)
    timer = null
    if (onAbort) signal?.removeEventListener('abort', onAbort)
    try { server?.close() } catch {}
    try { server?.closeAllConnections?.() } catch {}
  }
  const finish = (ticket) => {
    if (settled) return
    settled = true
    cleanup()
    resolveTicket(ticket)
  }
  const fail = (error) => {
    if (settled) return
    settled = true
    cleanup()
    rejectTicket(error)
  }

  server = createServer((req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1')
      if (req.method !== 'GET' || url.pathname !== '/github/callback') {
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('Not found')
        return
      }
      if (!safeEqualText(url.searchParams.get('nonce'), nonce)) {
        res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' })
        res.end('Invalid state')
        return
      }
      const ticket = String(url.searchParams.get('dsh_github_ticket') || '').trim()
      if (!ticket) {
        const html = githubCallbackPage(false, '未收到登录票据。请返回 acdRemote 重试。')
        res.writeHead(400, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
          'referrer-policy': 'no-referrer',
        })
        res.end(html, () => fail(new Error('GitHub 授权未返回有效票据，请重试')))
        return
      }
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        connection: 'close',
      })
      res.end(githubCallbackPage(true), () => finish(ticket))
    } catch {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' })
      res.end('Bad request')
    }
  })

  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  const address = server.address()
  if (!address || typeof address !== 'object') throw new Error('无法创建 GitHub 登录回调地址')
  const returnUrl = `http://127.0.0.1:${address.port}/github/callback?nonce=${encodeURIComponent(nonce)}`
  timer = setTimeout(() => fail(new Error('GitHub 授权超时，请重试')), timeoutMs)
  timer.unref?.()
  onAbort = () => fail(new Error('GitHub 登录已取消'))
  if (signal?.aborted) {
    onAbort()
  } else {
    signal?.addEventListener('abort', onAbort, { once: true })
  }

  return {
    returnUrl,
    ticketPromise,
    close() {
      if (settled) return
      settled = true
      cleanup()
    },
  }
}

function saveAccountSession({
  homeDir,
  gatewayUrl,
  email,
  slug,
  sessionCookie,
  accountTicketSecret = '',
  deviceName,
  deviceKey,
  authKind,
  identityStore = null,
}) {
  const cleanUrl = normalizeGatewayBase(gatewayUrl)
  const cleanEmail = String(email || '').trim().toLowerCase()
  const existing = loadIdentity(homeDir, identityStore)
  const sameAccount = existing
    && existing.kind === 'account'
    && String(existing.email || '').trim().toLowerCase() === cleanEmail
    && normalizeGatewayBase(existing.gatewayUrl) === cleanUrl
  const effectiveKey = isValidDeviceKey(deviceKey) ? String(deviceKey).trim() : defaultDeviceKey(homeDir)
  const identity = {
    version: 2,
    kind: 'account',
    gatewayUrl: cleanUrl,
    email: String(email || '').trim(),
    slug: String(slug || '').trim().toLowerCase(),
    sessionCookie: String(sessionCookie || '').trim(),
    accountTicketSecret: String(accountTicketSecret || (sameAccount ? existing.accountTicketSecret : '') || '').trim(),
    deviceName: String(deviceName || os.hostname()).trim(),
    deviceKey: effectiveKey,
    authKind,
    remotes: sameAccount ? normalizeRemotes(existing.remotes, cleanUrl) : {},
    hostId: '',
    secret: '',
    updatedAt: Date.now(),
  }
  return saveIdentity(homeDir, identity, identityStore)
}

function saveLegacySingleIdentity({ homeDir, gatewayUrl, email, slug = '', deviceName, deviceKey, data, authKind, identityStore = null }) {
  const hostId = String(data.user?.hostId || data.hostId || data.device?.hostId || '').trim()
  const secret = String(data.user?.agentSecret || data.agentSecret || data.secret || data.device?.agentSecret || data.device?.secret || '').trim()
  const accountTicketSecret = String(data.accountTicketSecret || data.user?.accountTicketSecret || '').trim()
  if (!hostId || !secret) {
    throw new Error('服务端未返回有效的账号会话或设备凭据')
  }
  const effectiveKey = isValidDeviceKey(deviceKey) ? String(deviceKey).trim() : defaultDeviceKey(homeDir)
  const identity = {
    version: 2,
    kind: 'account',
    gatewayUrl: normalizeGatewayBase(gatewayUrl),
    email: String(data.user?.email || email || '').trim(),
    slug: String(data.user?.slug || data.slug || slug || '').trim().toLowerCase(),
    sessionCookie: '',
    accountTicketSecret,
    deviceName: String(deviceName || data.user?.deviceLabel || data.deviceLabel || os.hostname()).trim(),
    deviceKey: effectiveKey,
    authKind,
    remotes: {},
    hostId,
    secret,
    updatedAt: Date.now(),
  }
  return saveIdentity(homeDir, identity, identityStore)
}

export async function loginWithPassword({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  email,
  password,
  deviceName = os.hostname(),
  deviceKey = '',
  appKey = '',
  identityStore = null,
} = {}) {
  const cleanEmail = String(email || '').trim()
  const cleanPwd = String(password || '')
  if (!cleanEmail || !cleanPwd) throw new Error('请输入邮箱和密码')
  const effectiveKey = isValidDeviceKey(deviceKey) ? String(deviceKey).trim() : defaultDeviceKey(homeDir)
  const label = String(deviceName || os.hostname()).trim()

  // 只登录账号会话，不立即分配 remote；后续由运行时按在线 Agent 动态分配
  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/auth/app-login',
    { email: cleanEmail, password: cleanPwd, registerDevice: false, deviceKey: effectiveKey, deviceLabel: label },
    appKeyHeaders(appKey),
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `登录失败（HTTP ${res.status}）`)
  }
  if (!res.sessionCookie) {
    throw new Error('中继服务端未返回账号会话 Cookie（dsh_hub_user），请升级中继服务后重试')
  }
  return saveAccountSession({
    homeDir,
    gatewayUrl: res.baseUrl,
    email: res.data.user?.email || cleanEmail,
    slug: res.data.user?.slug || '',
    sessionCookie: res.sessionCookie,
    accountTicketSecret: res.data.accountTicketSecret || res.data.user?.accountTicketSecret || '',
    deviceName: label,
    deviceKey: effectiveKey,
    authKind: 'account',
    identityStore,
  })
}

export async function sendEmailCode({
  gatewayUrl = DEFAULT_GATEWAY_URL,
  email,
  purpose = 'register',
  appKey = '',
} = {}) {
  const cleanEmail = String(email || '').trim()
  if (!cleanEmail) throw new Error('请输入邮箱地址')
  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/auth/app-send-code',
    { email: cleanEmail, purpose },
    appKeyHeaders(appKey),
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `验证码发送失败（HTTP ${res.status}）`)
  }
  return { ok: true, message: res.data?.message || '验证码已发送' }
}

export async function registerAccount({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  email,
  code,
  password,
  deviceName = os.hostname(),
  deviceKey = '',
  appKey = '',
  identityStore = null,
} = {}) {
  const cleanEmail = String(email || '').trim()
  const cleanCode = String(code || '').trim()
  const cleanPwd = String(password || '')
  if (!cleanEmail || !cleanCode || !cleanPwd) throw new Error('请完整填写邮箱、验证码和密码')
  const effectiveKey = isValidDeviceKey(deviceKey) ? String(deviceKey).trim() : defaultDeviceKey(homeDir)
  const label = String(deviceName || os.hostname()).trim()

  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/auth/app-register',
    {
      email: cleanEmail,
      code: cleanCode,
      password: cleanPwd,
      confirmPassword: cleanPwd,
      registerDevice: false,
      deviceKey: effectiveKey,
      deviceLabel: label,
    },
    appKeyHeaders(appKey),
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `注册失败（HTTP ${res.status}）`)
  }
  if (res.sessionCookie) {
    return saveAccountSession({
      homeDir,
      gatewayUrl: res.baseUrl,
      email: res.data.user?.email || cleanEmail,
      slug: res.data.user?.slug || '',
      sessionCookie: res.sessionCookie,
      accountTicketSecret: res.data.accountTicketSecret || res.data.user?.accountTicketSecret || '',
      deviceName: label,
      deviceKey: effectiveKey,
      authKind: 'account',
      identityStore,
    })
  }
  // 注册成功但服务端未返回会话 Cookie 时，走一次纯会话登录
  return loginWithPassword({ homeDir, gatewayUrl: res.baseUrl, email: cleanEmail, password: cleanPwd, deviceName: label, deviceKey: effectiveKey, appKey, identityStore })
}

export async function importSessionCookie({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  cookie,
  deviceName = os.hostname(),
  deviceKey = '',
  identityStore = null,
} = {}) {
  const cookieHeader = normalizeCookieHeader(cookie)
  if (!cookieHeader) throw new Error('请输入 dsh_hub_user 会话 Cookie')
  const effectiveKey = isValidDeviceKey(deviceKey) ? String(deviceKey).trim() : defaultDeviceKey(homeDir)
  const label = String(deviceName || os.hostname()).trim()

  // 使用只读 GET 校验会话并拉取账号信息，不在导入时提前创建 remote
  const res = await requestJsonWithFailover(gatewayUrl, {
    method: 'GET',
    path: '/api/account/hosts',
    headers: { cookie: cookieHeader },
  })
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `Cookie 校验失败（HTTP ${res.status}）`)
  }
  const hosts = Array.isArray(res.data.hosts) ? res.data.hosts : []
  const slugFromHost = hosts[0]?.hostId?.includes('/') ? hosts[0].hostId.split('/')[0] : ''
  return saveAccountSession({
    homeDir,
    gatewayUrl: res.baseUrl,
    email: res.data.email || '',
    slug: res.data.slug || slugFromHost,
    sessionCookie: cookieHeader,
    deviceName: label,
    deviceKey: effectiveKey,
    authKind: 'cookie',
    identityStore,
  })
}

/**
 * GitHub OAuth 桌面登录：
 * 1. 在 127.0.0.1 创建一次性回调服务；
 * 2. 以 purpose=session 发起授权（升级后的中继不提前分配 remote，直接回传会话 Cookie）；
 * 3. 兼容旧版未升级中继（若服务端返回单节点 hostId + secret 而无 sessionOnly，则回退为兼容单节点模式）。
 */
export async function loginWithGitHub({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  deviceName = os.hostname(),
  deviceKey = '',
  identityStore = null,
  openExternal = null,
  timeoutMs = GITHUB_LOGIN_TIMEOUT_MS,
  signal,
} = {}) {
  const base = normalizeGatewayBase(gatewayUrl)
  const label = String(deviceName || os.hostname()).trim()
  const effectiveKey = isValidDeviceKey(deviceKey) ? String(deviceKey).trim() : defaultDeviceKey(homeDir)
  const nonce = randomBytes(32).toString('base64url')
  const opener = typeof openExternal === 'function' ? openExternal : openSystemBrowser

  const callback = await openGitHubCallbackServer({ nonce, timeoutMs, signal })
  let browserOpened = false
  try {
    const params = new URLSearchParams({
      purpose: 'session',
      returnUrl: callback.returnUrl,
      deviceKey: effectiveKey,
      deviceLabel: label,
    })
    const startResponse = await fetchWithProxy(`${base}/api/auth/github/start?${params}`, {
      method: 'GET',
      redirect: 'manual',
      headers: { accept: 'application/json, text/html;q=0.8', 'user-agent': 'acdRemote' },
      signal: AbortSignal.timeout(15_000),
    })
    let authUrl = ''
    if (startResponse.status >= 300 && startResponse.status < 400) {
      const location = String(startResponse.headers.get('location') || '')
      try {
        const parsed = new URL(location)
        if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') {
          throw new Error('unexpected_host')
        }
        authUrl = parsed.toString()
      } catch {
        throw new Error('GitHub 登录跳转地址无效')
      }
    } else {
      let body = {}
      try { body = await startResponse.json() } catch {}
      if (body?.error === 'github_oauth_disabled') {
        throw new Error('当前中继未启用 GitHub OAuth，请改用邮箱登录或联系节点管理员')
      }
      throw new Error(body?.message || `GitHub 登录暂不可用（HTTP ${startResponse.status}）`)
    }

    if (signal?.aborted) throw new Error('GitHub 登录已取消')
    await opener(authUrl)
    browserOpened = true
    const ticket = await callback.ticketPromise

    const exchangeResponse = await fetchWithProxy(`${base}/api/auth/github/plugin-ticket`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'user-agent': 'acdRemote' },
      body: JSON.stringify({ ticket }),
      signal: AbortSignal.timeout(15_000),
    })
    let data = {}
    try { data = await exchangeResponse.json() } catch {}
    const sessionCookie = extractCookieFromHeaders(exchangeResponse.headers, SESSION_COOKIE_NAME)

    if (exchangeResponse.ok && data?.ok && (data.sessionOnly || sessionCookie)) {
      if (!sessionCookie) {
        throw new Error('GitHub 登录成功但中继未返回会话 Cookie，请重试')
      }
      return saveAccountSession({
        homeDir,
        gatewayUrl: base,
        email: String(data.email || '').trim(),
        slug: String(data.slug || '').trim(),
        sessionCookie,
        accountTicketSecret: String(data.accountTicketSecret || '').trim(),
        deviceName: label,
        deviceKey: effectiveKey,
        authKind: 'github',
        identityStore,
      })
    }

    if (!exchangeResponse.ok || !data?.ok || !data?.hostId || !data?.secret) {
      if (data?.error === 'plugin_password_setup_required') {
        throw new Error('该账号尚未完成中转密码设置，请先在手机端或网页端设置后重试')
      }
      throw new Error(data?.message || `GitHub 登录失败（HTTP ${exchangeResponse.status}）`)
    }

    return saveLegacySingleIdentity({
      homeDir,
      gatewayUrl: base,
      email: String(data.email || '').trim(),
      slug: String(data.slug || '').trim(),
      deviceName: label,
      deviceKey: effectiveKey,
      data,
      authKind: 'github',
      identityStore,
    })
  } catch (error) {
    if (!browserOpened && !signal?.aborted) callback.close()
    throw error
  }
}

export async function fetchAccountTicketSecret(gatewayUrl, { hostId, secret } = {}) {
  const cleanHostId = String(hostId || '').trim()
  const cleanSecret = String(secret || '').trim()
  if (!cleanHostId || !cleanSecret) return ''
  try {
    const res = await requestJsonWithFailover(gatewayUrl, {
      method: 'GET',
      path: '/api/account/host/ticket-secret',
      headers: {
        'x-agent-host-id': cleanHostId,
        'x-agent-secret': cleanSecret,
      },
    })
    if (res.ok && res.data?.ok && res.data?.accountTicketSecret) {
      return String(res.data.accountTicketSecret).trim()
    }
  } catch {}
  return ''
}

export async function listAccountHosts({ identity } = {}) {
  if (!identity?.sessionCookie) {
    throw new Error('当前登录状态不包含账号会话，请重新登录')
  }
  const res = await requestJsonWithFailover(identity.gatewayUrl, {
    method: 'GET',
    path: '/api/account/hosts',
    headers: { cookie: normalizeCookieHeader(identity.sessionCookie) },
  })
  if (!res.ok || !res.data?.ok) {
    const err = new Error(res.data?.message || res.data?.error || `查询设备列表失败（HTTP ${res.status}）`)
    err.status = res.status
    err.code = res.data?.error || ''
    throw err
  }
  return {
    ok: true,
    email: String(res.data.email || identity.email || ''),
    slug: String(res.data.slug || identity.slug || ''),
    hosts: Array.isArray(res.data.hosts) ? res.data.hosts : [],
    gatewayUrl: res.baseUrl,
  }
}

/**
 * 为指定在线 Agent 幂等分配专属 remoteN：
 * - 优先调用新版 /api/account/hosts/enroll（按合法 deviceKey 幂等去重 + 写入 agentType）；
 * - 若对接的是未升级的旧版中继（返回 404/405），自动回退到 /api/account/hosts 并补充拉取 ticketSecret。
 */
export async function enrollAgentRemote({
  homeDir,
  identity,
  agentType,
  deviceName = '',
  force = false,
  identityStore = null,
} = {}) {
  const cleanType = normalizeAgentType(agentType)
  if (!cleanType) throw new Error(`不支持的 Agent 类型: ${agentType}`)
  if (!identity || !isAccountModeIdentity(identity)) {
    throw new Error('当前未处于账号会话模式，无法按 Agent 分配 remote')
  }
  const baseUrl = normalizeGatewayBase(identity.gatewayUrl)
  const existingRemotes = normalizeRemotes(identity.remotes, baseUrl)
  if (!force && existingRemotes[cleanType]) {
    return { identity, remote: existingRemotes[cleanType], created: false, rotated: false, reusedLocal: true }
  }
  if (!identity.sessionCookie) {
    throw new Error('当前登录状态缺少账号会话 Cookie，请重新登录后再分配节点')
  }
  const baseLabel = String(deviceName || identity.deviceName || os.hostname()).trim()
  const label = `${baseLabel} · ${AGENT_LABELS[cleanType]}`.slice(0, 40)
  const deviceKey = agentDeviceKey(homeDir, cleanType)
  const cookieHeader = normalizeCookieHeader(identity.sessionCookie)

  let res = await requestJsonWithFailover(baseUrl, {
    method: 'POST',
    path: '/api/account/hosts/enroll',
    headers: { cookie: cookieHeader },
    body: { deviceKey, deviceLabel: label, label, agentType: cleanType },
  })
  // 旧版未升级中继没有 /enroll 接口时，自动回退到 /api/account/hosts
  if (res.status === 404 || res.status === 405) {
    res = await requestJsonWithFailover(baseUrl, {
      method: 'POST',
      path: '/api/account/hosts',
      headers: { cookie: cookieHeader },
      body: { deviceKey, deviceLabel: label, label, agentType: cleanType },
    })
  }
  if (!res.ok || !res.data?.ok) {
    const err = new Error(res.data?.message || res.data?.error || `为 ${AGENT_LABELS[cleanType]} 分配 remote 失败（HTTP ${res.status}）`)
    err.status = res.status
    err.code = res.data?.error || ''
    throw err
  }

  const hostId = String(res.data.hostId || res.data.host?.hostId || '').trim()
  const secret = String(res.data.agentSecret || res.data.secret || '').trim()
  if (!hostId || !secret) {
    throw new Error(`服务端未为 ${AGENT_LABELS[cleanType]} 返回有效的 hostId 或 agentSecret`)
  }
  let ticketSecret = String(res.data.accountTicketSecret || identity.accountTicketSecret || '').trim()
  if (!ticketSecret) {
    ticketSecret = await fetchAccountTicketSecret(res.baseUrl, { hostId, secret })
  }
  const publicUrl = String(res.data.host?.publicUrl || res.data.host?.entryUrl || `${res.baseUrl}/${hostId}`).trim()
  const remote = {
    agentType: cleanType,
    hostId,
    secret,
    publicUrl,
    deviceKey,
    deviceName: String(res.data.host?.label || label).trim(),
    accountTicketSecret: ticketSecret,
    updatedAt: Date.now(),
  }
  const slug = String(identity.slug || (hostId.includes('/') ? hostId.split('/')[0] : '')).trim().toLowerCase()
  const updated = saveIdentity(homeDir, {
    ...identity,
    version: 2,
    kind: 'account',
    gatewayUrl: res.baseUrl,
    slug,
    accountTicketSecret: ticketSecret || identity.accountTicketSecret || '',
    remotes: { ...existingRemotes, [cleanType]: remote },
    updatedAt: Date.now(),
  }, identityStore)
  return {
    identity: updated,
    remote,
    created: Boolean(res.data.created ?? true),
    rotated: Boolean(res.data.rotated),
    reusedLocal: false,
  }
}

/**
 * 解绑并删除指定 Agent 的 remote：
 * - 优先调用新版 /api/account/hosts/delete（允许删除任意一台，含最后一台）；
 * - 若对接旧版中继（404/405），回退到 /api/account/hosts/revoke。
 */
export async function deleteAgentRemote({
  homeDir,
  identity,
  agentType,
  identityStore = null,
} = {}) {
  const cleanType = normalizeAgentType(agentType)
  if (!cleanType) throw new Error(`不支持的 Agent 类型: ${agentType}`)
  if (!identity) return { identity: null, removed: false, hostId: '', serverDeleted: false, serverWarning: '' }

  const baseUrl = normalizeGatewayBase(identity.gatewayUrl)
  const remotes = normalizeRemotes(identity.remotes, baseUrl)
  const target = remotes[cleanType]
  if (!target) {
    return { identity, removed: false, hostId: '', serverDeleted: false, serverWarning: '' }
  }

  let serverDeleted = false
  let serverWarning = ''
  if (identity.sessionCookie) {
    const cookieHeader = normalizeCookieHeader(identity.sessionCookie)
    let res = await requestJsonWithFailover(baseUrl, {
      method: 'POST',
      path: '/api/account/hosts/delete',
      headers: { cookie: cookieHeader },
      body: { hostId: target.hostId },
    })
    if (res.status === 404 && (!res.data?.error || res.data.error === 'not_found')) {
      // 某些旧版服务对未知路由返回无 error 或 not_found 的 404，尝试回退 /revoke
      res = await requestJsonWithFailover(baseUrl, {
        method: 'POST',
        path: '/api/account/hosts/revoke',
        headers: { cookie: cookieHeader },
        body: { hostId: target.hostId },
      })
    } else if (res.status === 405) {
      res = await requestJsonWithFailover(baseUrl, {
        method: 'POST',
        path: '/api/account/hosts/revoke',
        headers: { cookie: cookieHeader },
        body: { hostId: target.hostId },
      })
    }
    if (res.ok && res.data?.ok !== false) {
      serverDeleted = true
    } else if (res.status === 404 && res.data?.error === 'host_not_found') {
      serverDeleted = true
    } else if (res.status === 409 && (res.data?.error === 'last_host' || res.data?.error === 'primary_host')) {
      serverWarning = res.data?.message || '当前中继不支持删除该主节点，已在本地解除绑定'
    } else {
      serverWarning = res.data?.message || res.data?.error || `远端节点删除未完成（HTTP ${res.status}），已在本地解除绑定`
    }
  }

  delete remotes[cleanType]
  const updated = saveIdentity(homeDir, {
    ...identity,
    remotes,
    updatedAt: Date.now(),
  }, identityStore)
  return {
    identity: updated,
    removed: true,
    hostId: target.hostId,
    serverDeleted,
    serverWarning,
  }
}

export function configureManualRelay({
  homeDir,
  gatewayUrl,
  hostId,
  secret,
  accountTicketSecret = '',
  deviceName = os.hostname(),
  identityStore = null,
} = {}) {
  const cleanUrl = normalizeGatewayBase(gatewayUrl)
  const cleanHostId = String(hostId || '').trim()
  const cleanSecret = String(secret || '').trim()
  if (!cleanUrl || !cleanHostId || !cleanSecret) {
    throw new Error('请完整填写中转 URL、Host ID 和 Agent Secret')
  }
  const identity = {
    version: 1,
    kind: 'manual',
    gatewayUrl: cleanUrl,
    email: '',
    hostId: cleanHostId,
    secret: cleanSecret,
    accountTicketSecret: String(accountTicketSecret || '').trim(),
    deviceName: String(deviceName || os.hostname()).trim(),
    deviceKey: defaultDeviceKey(homeDir),
    authKind: 'manual',
    updatedAt: Date.now(),
  }
  return saveIdentity(homeDir, identity, identityStore)
}

export function ensureHomeDirs(homeDir) {
  mkdirSync(join(homeDir, 'state'), { recursive: true })
  mkdirSync(join(homeDir, 'logs'), { recursive: true })
}
