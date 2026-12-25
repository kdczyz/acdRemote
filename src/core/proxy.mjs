/**
 * 边缘代理：Cloudflare 隧道唯一入口。
 *
 * 三条通道：
 *   1) /__dsh/*        —— 握手、绑定、端到端加密数据面、shim 分发；
 *   2) 已认证静态通道  —— SPA 外壳与静态资源（经 relay 注入上游 cookie 后转发）；
 *   3) /__dsh/ws      —— 加密 WebSocket 桥，承载 DSH 实时流。
 *
 * 安全边界：Cloudflare 只能看到 path 前缀、密文与体积；Access 凭证 / DSH launch token /
 * 上游会话 cookie 全部只在浏览器↔relay 的加密通道内，或以 fragment（#k=）形式从不离开浏览器。
 */
import http from 'node:http'
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createGzip, gunzipSync, gzipSync } from 'node:zlib'
import {
  FRAME_CLOSE,
  FRAME_CONTROL,
  FRAME_DATA,
  FrameDecoder,
  PASSWORD_KDF_ITERATIONS,
  PROTO_VERSION_V2,
  PROTO_VERSION_V3,
  deriveKeys,
  derivePasswordKey,
  encodeLengthPrefixed,
  frameAadExtra,
  newSessionId,
  openFrame,
  passwordKdfSalt,
  sealFrame,
  sharedSecret,
  verifyBindProof,
} from './crypto.mjs'
import { b64u, unb64u } from './util.mjs'
import { acceptUpgrade, connectWebSocket } from './ws.mjs'
import { ConnectPassword } from './password.mjs'
import { CredentialStore } from './credentials.mjs'
import { createAgentBridge } from './agent-bridge.mjs'

const __dirname = dirname(fileURLToPath(import.meta.url))
const SHIM_PATH = join(__dirname, 'shim.js')

const HOP_BY_HOP = new Set([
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
  'sec-websocket-extensions',
  'sec-websocket-key',
  'sec-websocket-version',
  'sec-websocket-accept',
])

const STRIP_RESPONSE = new Set(['set-cookie', 'content-length', 'content-encoding', 'transfer-encoding', 'connection'])

const DROP_REQUEST = new Set([
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-forwarded-host',
  'x-forwarded-port',
  'x-real-ip',
  'forwarded',
  'cf-connecting-ip',
  'cf-ipcountry',
  'cf-ray',
  'cf-visitor',
  'cf-warp-tag-id',
  'cdn-loop',
  'true-client-ip',
  'cf-access-jwt-assertion',
  'cf-access-authenticated-user-email',
])

const E2E_PREFIX = '/__dsh'
// 物理主屏幕共享沿用 DSH host-screen 的原始路由。
const HOST_SCREEN_PREFIX = '/botmode/api/host-screen/'
const HOST_SCREEN_TOKEN_HEADER = 'x-acd-host-screen-token'
// /gw/* 直通本机 botscreen 网关（默认 127.0.0.1:6200）。画面与输入走同一条 WS 链路：
// Cloudflare 对 application/octet-stream 会缓冲，对 WS 是逐帧透传；同时省掉经 DSH 主进程中转的一跳。
const GATEWAY_PREFIX = '/gw'
const SESSION_COOKIE = 'dshr_sid'
// App 直连通道的 cookie 必须用 dsh-auth- 前缀：Android 客户端的 CookieJar 只持久化该前缀
const PLAIN_COOKIE = 'dsh-auth-relay'
const PLAIN_COOKIE_ALIASES = ['dsh-auth-relay', 'dshr_plain']

const nullLogger = { info() {}, warn() {}, error() {} }

export function createEdge({ config, keys, sessions, upstream, logger = nullLogger, shimSource = null, connectPassword = null, credentials = null, agentBridge = undefined, closeAgentBridge = undefined, agentType = null, ensureVirtualScreenGateway = null, hostScreenTarget = null, hostScreenToken = '' }) {
  const stats = { startedAt: Date.now(), requests: 0, e2e: 0, ws: 0, bytesIn: 0, bytesOut: 0, errors: 0, rejected: 0 }
  const shim = shimSource ?? readFileSync(SHIM_PATH, 'utf8')
  const shimBuild = createHash('sha256').update(shim).digest('hex').slice(0, 12)
  const plainSessions = new Map()
  const sessions_ttl = config.e2e.sessionTtlHours * 3_600_000
  const credStore = credentials ?? new CredentialStore({ stateDir: config.stateDir, logger })
  const cleanAgentType = typeof agentType === 'string' && agentType.trim() ? agentType.trim().toLowerCase() : null
  const shouldCloseAgentBridge = closeAgentBridge !== undefined ? Boolean(closeAgentBridge) : agentBridge === undefined
  const resolvedAgentBridge = agentBridge === false
    ? null
    : (agentBridge ?? createAgentBridge({ dshAvailable: () => Boolean(upstream?.ready), logger }))

  async function ensureVirtualScreenReady() {
    if (typeof ensureVirtualScreenGateway !== 'function') return null
    try {
      return await ensureVirtualScreenGateway()
    } catch (error) {
      logger.warn?.('[proxy] 虚拟屏网关启动失败:', String(error?.message || error))
      return { available: false, error: String(error?.message || error) }
    }
  }

  // ── 账号免密绑定：验证中转网关签发的短期票据（App 不持有任何共享密钥） ──
  // 票据 = base64url(payload).base64url(HMAC-SHA256(accountTicketKey, "dsh-account-ticket-v1"|payloadB64))
  // payload = "email|hostId|expMs|nonce"；bindKey = SHA256(ticket ASCII)，两端一致。
  const accountTicketSecret = String(config.e2e?.accountTicketSecret || '').trim()
  const accountTicketKey = accountTicketSecret
    ? createHmac('sha256', accountTicketSecret).update('dsh-account-ticket-v1').digest()
    : null
  function verifyAccountTicket(ticket) {
    if (!accountTicketKey || typeof ticket !== 'string') return null
    const parts = ticket.split('.')
    if (parts.length !== 2) return null
    const [payloadB64, sig] = parts
    const expected = createHmac('sha256', accountTicketKey).update(payloadB64).digest('base64url')
    const a = Buffer.from(sig)
    const b = Buffer.from(expected)
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null
    let email = ''
    let hostId = ''
    let exp = 0
    let nonce = ''
    try {
      const bits = Buffer.from(payloadB64, 'base64url').toString('utf8').split('|')
      email = bits[0] || ''
      hostId = String(bits[1] || '').toLowerCase()
      exp = Number(bits[2])
      nonce = bits[3] || ''
    } catch { return null }
    if (!email.includes('@') || !hostId || !nonce || !Number.isFinite(exp) || exp < Date.now()) return null
    return { email, hostId }
  }
  // 密码防爆破冷却器：连续错误 >= 3 次后每次冷却 30s（覆盖零知识 /__dsh/bind 与兼容 /__dsh/connect）
  const passwordCooldownMs = Number(config.proxy?.passwordCooldownMs ?? 30_000)
  const passwordMaxFailures = Number(config.proxy?.passwordMaxFailures ?? 3)
  const passwordAttempts = new Map() // clientKey -> { failures, lockedUntil }

  function passwordClientKey(req) {
    const ip = clientAddr(req)
    return ip || 'unknown'
  }

  function checkPasswordCooldown(req) {
    const key = passwordClientKey(req)
    const rec = passwordAttempts.get(key)
    if (!rec) return null
    const now = Date.now()
    if (rec.lockedUntil && rec.lockedUntil > now) {
      const retryAfterSec = Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000))
      return { retryAfterSec, failures: rec.failures }
    }
    return null
  }

  function recordPasswordFailure(req) {
    const key = passwordClientKey(req)
    const now = Date.now()
    const prev = passwordAttempts.get(key) || { failures: 0, lockedUntil: 0 }
    const failures = prev.failures + 1
    let cooldownSec = 0
    let lockedUntil = 0
    if (failures >= passwordMaxFailures) {
      lockedUntil = now + passwordCooldownMs
      cooldownSec = Math.max(1, Math.ceil(passwordCooldownMs / 1000))
    }
    passwordAttempts.set(key, { failures, lockedUntil })
    return { failures, cooldownSec }
  }

  function clearPasswordFailures(req) {
    passwordAttempts.delete(passwordClientKey(req))
  }
  // 自托管连接密码：未显式传入时按 config 构造（向后兼容老调用方/测试）
  const password = connectPassword ?? new ConnectPassword({
    stateDir: config.stateDir,
    configPassword: config.proxy?.connectPassword ?? null,
    logger,
  })
  const gatewayTarget = {
    host: String(config.gateway?.host || '127.0.0.1'),
    port: Number(config.gateway?.port ?? 6200),
    adminToken: String(config.gateway?.adminToken || process.env.BOTSCREEN_ADMIN_TOKEN || '').trim(),
  }
  const gatewayWsBase = `ws://${gatewayTarget.host}:${String(gatewayTarget.port)}`

  const server = http.createServer((req, res) => {
    stats.requests += 1
    route(req, res).catch((error) => {
      stats.errors += 1
      logger.error('request failed', { url: req.url, error: String(error?.message ?? error) })
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' })
      }
      if (!res.writableEnded) res.end('relay error\n')
    })
  })

  server.on('upgrade', (req, socket, head) => {
    handleUpgrade(req, socket, head).catch((error) => {
      stats.errors += 1
      logger.error('upgrade failed', { url: req.url, error: String(error?.message ?? error) })
      try {
        socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n')
      } catch {}
    })
  })

  // ───────────────────────────── 路由 ─────────────────────────────

  function isStrictE2e() {
    return Boolean(config.e2e?.enabled && config.e2e?.strict)
  }

  function isPlaintextBusinessPath(pathname) {
    return (
      pathname === '/api'
      || pathname.startsWith('/api/')
      || pathname === '/botmode/api'
      || pathname.startsWith('/botmode/api/')
      || pathname === GATEWAY_PREFIX
      || pathname.startsWith(`${GATEWAY_PREFIX}/`)
      || pathname === '/__agent'
      || pathname.startsWith('/__agent/')
    )
  }

  async function route(req, res) {
    const url = new URL(normalizePath(req.url), 'http://relay.invalid')
    if (url.pathname === `${E2E_PREFIX}/health`) return sendJson(res, 200, healthPayload())
    if (url.pathname === `${E2E_PREFIX}/shim.js`) return sendShim(req, res)

    // 严格零知识模式：拒绝明文密码连接与明文 token 握手
    if (url.pathname === `${E2E_PREFIX}/connect`) {
      // 扫码无密码参数且浏览器打开时，直接展示零知识密码解锁页（二维码不含密码也不含 token）
      if (req.method === 'GET' && !url.searchParams.has('password') && wantsHtml(req)) {
        return sendUnlockPage(req, res)
      }
      if (isStrictE2e()) {
        stats.rejected += 1
        return sendJson(res, 403, {
          error: 'e2e_strict_required',
          hint: '严格零知识模式已开启，禁止明文 /__dsh/connect；请使用支持 E2EE v2 零知识口令绑定的客户端',
        })
      }
      return handleConnect(req, res, url)
    }

    if (config.e2e.enabled) {
      if (url.pathname === `${E2E_PREFIX}/handshake`) return handleHandshake(req, res)
      if (url.pathname === `${E2E_PREFIX}/bind`) return handleBind(req, res)
      if (url.pathname === `${E2E_PREFIX}/v3/pair`) return handleV3Pair(req, res)
      if (url.pathname === `${E2E_PREFIX}/v3/challenge`) return handleV3Challenge(req, res, url)
      if (url.pathname === `${E2E_PREFIX}/v3/bind`) return handleV3Bind(req, res)
      if (url.pathname === `${E2E_PREFIX}/e2e`) return handleE2E(req, res)
      if (url.pathname === `${E2E_PREFIX}/link`) return handleLink(req, res)
    }

    // /gw/* —— 直通本机 botscreen 网关（画面流 / 预览 / 健康检查）；必须在 ?token= 兼容分支之前拦截
    if (url.pathname === GATEWAY_PREFIX || url.pathname.startsWith(`${GATEWAY_PREFIX}/`)) {
      if (isStrictE2e()) {
        stats.rejected += 1
        return sendJson(res, 403, {
          error: 'e2e_strict_required',
          hint: '严格零知识模式下 /gw/* 必须经 /__dsh/e2e 或 /__dsh/ws 端到端加密访问',
        })
      }
      const plain = plainSessionFromRequest(req)
      const session = sessionFromRequest(req, url)
      if (!plain && !session) {
        stats.rejected += 1
        return sendJson(res, 401, { error: 'unauthorized', hint: 'gateway route needs the relay session cookie' })
      }
      const rewritten = rewriteGatewayUrl(url)
      if (!gatewayPathAllowed(rewritten.pathname, req.method)) {
        stats.rejected += 1
        return sendJson(res, 403, { error: 'forbidden', hint: 'only screen stream / preview / state are exposed' })
      }
      await ensureVirtualScreenReady()
      return proxyStatic(req, res, rewritten, { injectE2eShim: false, retried: true, target: gatewayTarget })
    }

    // 旧式 ?token= 链接（兼容 / 备用通道，严格模式下禁用）
    if ((config.proxy.legacyToken || config.proxy.appBridge) && url.searchParams.has('token')) {
      if (isStrictE2e()) {
        stats.rejected += 1
        return sendJson(res, 403, {
          error: 'e2e_strict_required',
          hint: '严格零知识模式已开启，禁止明文 ?token= 通道',
        })
      }
      return handleLegacyToken(req, res, url)
    }

    const session = sessionFromRequest(req, url)
    const plain = isStrictE2e() ? null : plainSessionFromRequest(req)
    if (isStrictE2e() && isPlaintextBusinessPath(url.pathname)) {
      stats.rejected += 1
      return sendJson(res, 403, {
        error: 'e2e_strict_required',
        hint: '严格零知识模式下业务接口必须经 /__dsh/e2e 密文帧发送',
      })
    }
    if (!session && !plain) {
      if (wantsHtml(req)) return sendUnlockPage(req, res)
      stats.rejected += 1
      if (isStrictE2e()) {
        return sendJson(res, 403, { error: 'e2e_strict_required', hint: 'open the link with #k=<key> or bind via /__dsh/bind' })
      }
      return sendJson(res, 401, { error: 'unauthorized', hint: 'open the link that contains #k=<key>' })
    }
    // 只有 E2E 加密会话（dshr_sid）才注入 shim.js；明文/App 直连通道（?token=）直接走普通 cookie，
    // 否则浏览器打开 App 链接时会被 shim.js 劫持 fetch 并报错「地址缺少 #k=<key> 访问密钥」。
    return proxyStatic(req, res, url, { injectE2eShim: Boolean(session && config.e2e.enabled) })
  }

  // ───────────────────────────── 会话 ─────────────────────────────

  /** 上游刷新：不强制重 bootstrap，失败按退避重试，避免单次握手抖动放大成整条上游重置。 */
  async function ensureUpstreamWithBackoff(attempts = 3) {
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      try {
        await upstream.ensure()
        if (upstream.ready) return true
      } catch (error) {
        logger.warn?.('upstream ensure failed', {
          attempt: attempt + 1,
          error: String(error?.message ?? error),
        })
      }
      if (attempt < attempts - 1) {
        await new Promise((resolve) => setTimeout(resolve, 200 * (2 ** attempt)))
      }
    }
    return upstream.ready
  }

  function sessionFromRequest(req, url = null) {
    const cookies = parseCookies(req.headers.cookie)
    const cookieSid = cookies[SESSION_COOKIE] || ''
    const headerSid = String(req.headers['x-dsh-e2e-sid'] ?? '').trim()
    const querySid = url ? String(url.searchParams.get('sid') ?? '').trim() : ''
    // 防会话混淆：若同时提供多个 sid 来源且不一致，直接拒绝
    const provided = [cookieSid, headerSid, querySid].filter(Boolean)
    if (provided.length === 0) return null
    const sid = provided[0]
    for (const candidate of provided) {
      if (candidate !== sid) return null
    }
    return sessions.get(sid)
  }

  function plainSessionFromRequest(req) {
    const cookies = parseCookies(req.headers.cookie)
    for (const name of PLAIN_COOKIE_ALIASES) {
      const token = cookies[name]
      if (!token) continue
      const entry = plainSessions.get(token)
      if (entry && entry.expiresAt >= Date.now()) return entry
      plainSessions.delete(token)
    }
    return null
  }

  function cookieAttributes(req, maxAgeSeconds) {
    const secure = isSecureRequest(req)
    return `Path=/; HttpOnly; SameSite=Lax; Max-Age=${String(maxAgeSeconds)}${secure ? '; Secure' : ''}`
  }

  function isSecureRequest(req) {
    const proto = String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim()
    if (proto === 'https') return true
    if (req.headers['cf-visitor']) {
      try {
        if (JSON.parse(String(req.headers['cf-visitor'])).scheme === 'https') return true
      } catch {}
    }
    return false
  }

  function bindSessionCookie(res, req, sid, ttlSeconds) {
    res.setHeader('set-cookie', `${SESSION_COOKIE}=${sid}; ${cookieAttributes(req, ttlSeconds)}`)
  }

  function healthPayload() {
    keys.reload()
    credStore.reload()
    return {
      ok: true,
      service: 'dsh-remote',
      e2e: config.e2e.enabled,
      e2eStrict: isStrictE2e(),
      version: 1,
      protoMax: PROTO_VERSION_V3,
      tunnelId: keys.tunnelId,
      ...(cleanAgentType ? { agentType: cleanAgentType } : {}),
      fingerprint: keys.fingerprint(),
      upstream: upstream.ready,
      agentBridge: Boolean(resolvedAgentBridge),
      sessions: sessions.size,
      credentials: credStore.list().length,
      ws: stats.ws,
      pskKid: keys.activePsk()?.kid ?? null,
      now: new Date().toISOString(),
    }
  }

  // ───────────────────────────── 握手 / 绑定 ─────────────────────────────

  function handleHandshake(req, res) {
    if (req.method !== 'GET') return sendJson(res, 405, { error: 'method_not_allowed' })
    keys.reload()
    const identity = keys.identity
    const tunnelId = keys.tunnelId
    const challenge = sessions.issueChallenge(identity, { tunnelId })
    const pwEnabled = Boolean(password.enabled())
    const authModes = pwEnabled ? ['credential', 'psk', 'password'] : ['credential', 'psk']
    if (accountTicketSecret) authModes.push('account')
    sendJson(
      res,
      200,
      {
        v: 1,
        protoMax: PROTO_VERSION_V3,
        kid: challenge.kid,
        spk: challenge.spk,
        nonce: challenge.nonce,
        exp: challenge.expiresAt,
        algo: 'ECDSA-P256-SHA256+ECDH-P256+HKDF-SHA256+AES-256-GCM',
        sid_len: 16,
        tunnelId,
        fingerprint: keys.fingerprint(),
        e2eStrict: isStrictE2e(),
        authModes,
        // 使用密码库里的 KDF 参数（v2 记录带自己的 salt），否则客户端派生密钥与服务端校验器不一致
        pwKdf: pwEnabled ? password.kdfParams(tunnelId) : null,
      },
      { 'cache-control': 'no-store' },
    )
  }

  async function handleBind(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
    if (!sameOrigin(req)) return deny(res, 403, 'bad_origin')
    const body = await readJsonBody(req, 8 * 1024)
    if (!body || (body.v !== 1 && body.v !== PROTO_VERSION_V2)) return sendJson(res, 400, { error: 'bad_request' })
    const protoVersion = body.v === PROTO_VERSION_V2 ? PROTO_VERSION_V2 : 1
    if (isStrictE2e() && protoVersion < PROTO_VERSION_V2) {
      stats.rejected += 1
      return deny(res, 403, 'e2e_v2_required')
    }
    const { kid, cpk, nonce, proof } = body
    const authMode = body.auth === 'password' ? 'password'
      : body.auth === 'account' ? 'account'
        : 'psk'
    if (typeof kid !== 'string' || typeof cpk !== 'string' || typeof nonce !== 'string' || typeof proof !== 'string') {
      return sendJson(res, 400, { error: 'bad_request' })
    }
    const challenge = sessions.consumeChallenge(nonce, kid)
    if (!challenge) return deny(res, 401, 'challenge_expired')
    keys.reload()
    const expectedTunnelId = challenge.tunnelId || keys.tunnelId
    if (protoVersion >= PROTO_VERSION_V2) {
      if (typeof body.tunnelId === 'string' && body.tunnelId.length > 0 && body.tunnelId !== expectedTunnelId) {
        stats.rejected += 1
        logger.warn('bind rejected: tunnel mismatch', { expected: expectedTunnelId, got: body.tunnelId, remote: clientAddr(req) })
        return deny(res, 403, 'tunnel_mismatch')
      }
    }
    const identity = keys.identityById(kid) ?? keys.identity
    const proofBuffer = unb64u(proof)
    const effectiveTunnelId = protoVersion >= PROTO_VERSION_V2 ? expectedTunnelId : null

    let matchedPskKid = null
    let verified = false
    if (authMode === 'password') {
      if (protoVersion < PROTO_VERSION_V2) {
        stats.rejected += 1
        return deny(res, 400, 'password_auth_requires_v2')
      }
      const cooldown = checkPasswordCooldown(req)
      if (cooldown) {
        stats.rejected += 1
        return sendJson(
          res,
          429,
          {
            error: 'password_cooldown',
            retryAfterSec: cooldown.retryAfterSec,
            failures: cooldown.failures,
            hint: `密码错误次数过多，请等待 ${cooldown.retryAfterSec} 秒后再试`,
          },
          { 'retry-after': String(cooldown.retryAfterSec) },
        )
      }
      const pwKey = password.derivedKey(effectiveTunnelId)
      if (!password.enabled() || !pwKey) {
        stats.rejected += 1
        return deny(res, 503, 'connect_password_not_set')
      }
      verified = verifyBindProof(pwKey, {
        kid,
        spk: identity.spki,
        cpk,
        nonce: challenge.nonce,
        tunnelId: effectiveTunnelId,
        auth: 'password',
        proof: proofBuffer,
      })
      matchedPskKid = 'password'
    } else if (authMode === 'account') {
      if (protoVersion < PROTO_VERSION_V2) {
        stats.rejected += 1
        return deny(res, 400, 'account_auth_requires_v2')
      }
      const ticket = typeof body.ticket === 'string' ? body.ticket : ''
      const claim = verifyAccountTicket(ticket)
      if (!claim) {
        stats.rejected += 1
        return deny(res, 401, 'invalid_account_ticket')
      }
      // 票据必须绑定本机 hostId，防止拿 A 设备的票据连 B 设备
      if (claim.hostId !== String(expectedTunnelId || '').toLowerCase()) {
        stats.rejected += 1
        return deny(res, 403, 'account_ticket_host_mismatch')
      }
      // bindKey = SHA256(ticket ASCII)，与 App 端一致
      const bindKey = createHash('sha256').update(ticket, 'utf8').digest()
      verified = verifyBindProof(bindKey, {
        kid,
        spk: identity.spki,
        cpk,
        nonce: challenge.nonce,
        tunnelId: effectiveTunnelId,
        auth: 'account',
        proof: proofBuffer,
      })
      matchedPskKid = `account:${claim.email}`
    } else {
      for (const candidate of keys.candidates()) {
        if (verifyBindProof(candidate.psk, {
          kid,
          spk: identity.spki,
          cpk,
          nonce: challenge.nonce,
          tunnelId: effectiveTunnelId,
          auth: 'psk',
          proof: proofBuffer,
        })) {
          matchedPskKid = candidate.kid
          verified = true
          break
        }
      }
    }

    if (!verified) {
      stats.rejected += 1
      logger.warn('bind rejected: bad proof', { kid, authMode, remote: clientAddr(req) })
      if (authMode === 'password') {
        const failInfo = recordPasswordFailure(req)
        const payload = {
          error: 'bad_connect_password',
          failures: failInfo.failures,
          ...(failInfo.cooldownSec > 0
            ? {
              cooldownSec: failInfo.cooldownSec,
              retryAfterSec: failInfo.cooldownSec,
              hint: `密码错误，已连续失败 ${failInfo.failures} 次，请冷却 ${failInfo.cooldownSec} 秒后重试`,
            }
            : { remaining: Math.max(0, passwordMaxFailures - failInfo.failures) }),
        }
        return sendJson(res, 401, payload, failInfo.cooldownSec > 0 ? { 'retry-after': String(failInfo.cooldownSec) } : {})
      }
      return deny(res, 401, 'bad_proof')
    }

    // 零知识密码 / 账号票据认证：成功即清零失败计数；非 DSH 专属节点无需唤醒 DSH 上游
    if (authMode === 'password' || authMode === 'account') {
      if (authMode === 'password') clearPasswordFailures(req)
      if (!cleanAgentType || cleanAgentType === 'dsh') {
        try {
          await upstream.ensure({ force: true })
        } catch (error) {
          logger.warn('e2e password bind upstream bootstrap failed', { error: String(error?.message ?? error) })
          if (!resolvedAgentBridge) {
            return sendJson(res, 502, { error: 'upstream_unavailable', detail: String(error?.message ?? error) })
          }
        }
        if (!upstream.ready && !resolvedAgentBridge) {
          return sendJson(res, 502, { error: 'upstream_unavailable' })
        }
      }
    }

    let secret
    try {
      secret = sharedSecret(identity.privateJwk, cpk)
    } catch (error) {
      return sendJson(res, 400, { error: 'bad_public_key', detail: String(error?.message ?? error) })
    }
    const sidBuffer = newSessionId()
    const sid = b64u(sidBuffer)
    const derived = deriveKeys({
      secret,
      salt: unb64u(challenge.nonce),
      kid,
      spk: identity.spki,
      cpk,
      sessionId: sidBuffer,
      tunnelId: effectiveTunnelId,
    })
    const session = sessions.create({
      sid: sidBuffer,
      kid,
      keys: derived,
      pskKid: matchedPskKid,
      protoVersion,
      tunnelId: effectiveTunnelId,
      authMode,
      remote: clientAddr(req),
      userAgent: req.headers['user-agent'] ?? null,
    })
    bindSessionCookie(res, req, sid, Math.floor(sessions_ttl / 1000))
    logger.info('session bound', {
      sid: `${sid.slice(0, 8)}…`,
      v: protoVersion,
      auth: authMode,
      tunnelId: effectiveTunnelId,
      kid,
      pskKid: matchedPskKid,
      remote: session.remote,
    })
    sendJson(
      res,
      200,
      {
        v: protoVersion,
        sid,
        tunnelId: effectiveTunnelId,
        auth: authMode,
        ttl: Math.floor(sessions_ttl / 1000),
        renewAfter: Math.floor((sessions_ttl * 0.7) / 1000),
        pskKid: matchedPskKid,
      },
      { 'cache-control': 'no-store' },
    )
  }

  // ─────────────────────── E2EE v3 非对称设备凭证 ───────────────────────

  /**
   * 一次性设备配对：POST /__dsh/v3/pair
   * 设备在本地生成不可导出的 ECDSA P-256 密钥对（WebCrypto extractable:false / Android Keystore），
   * 仅上传公钥 SPKI；服务端校验一次性配对码或首次零知识口令证明后，只落盘 {credId, pubSpki, tunnelId, exp}。
   */
  async function handleV3Pair(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
    if (!sameOrigin(req)) return deny(res, 403, 'bad_origin')
    const body = await readJsonBody(req, 16 * 1024)
    if (!body || typeof body.pubSpki !== 'string') {
      return sendJson(res, 400, { error: 'bad_request', hint: 'missing pubSpki' })
    }
    keys.reload()
    const tunnelId = keys.tunnelId
    const label = typeof body.label === 'string' && body.label.trim()
      ? body.label.trim().slice(0, 80)
      : String(req.headers['user-agent'] || 'Device').slice(0, 80)

    let authorized = false
    let pairLabel = label

    // 方式 1：一次性配对码（用完即焚）
    if (typeof body.pairCode === 'string' && body.pairCode.trim().length > 0) {
      const consumed = credStore.consumePairingCode(body.pairCode, tunnelId)
      if (!consumed) {
        stats.rejected += 1
        return deny(res, 401, 'invalid_or_expired_pair_code')
      }
      if (consumed.label && !body.label) pairLabel = consumed.label
      authorized = true
    } else if (body.auth === 'password') {
      // 方式 2：首次零知识口令证明（明文密码永不上网，配对完成后浏览器自动清除口令派生键，改用不可导出私钥）
      const cooldown = checkPasswordCooldown(req)
      if (cooldown) {
        stats.rejected += 1
        return sendJson(
          res,
          429,
          {
            error: 'password_cooldown',
            retryAfterSec: cooldown.retryAfterSec,
            failures: cooldown.failures,
            hint: `密码错误次数过多，请等待 ${cooldown.retryAfterSec} 秒后再试`,
          },
          { 'retry-after': String(cooldown.retryAfterSec) },
        )
      }
      const { kid, nonce, proof } = body
      if (typeof kid !== 'string' || typeof nonce !== 'string' || typeof proof !== 'string') {
        return sendJson(res, 400, { error: 'bad_request' })
      }
      const challenge = sessions.consumeChallenge(nonce, kid)
      if (!challenge) return deny(res, 401, 'challenge_expired')
      const expectedTunnelId = challenge.tunnelId || tunnelId
      if (typeof body.tunnelId === 'string' && body.tunnelId.length > 0 && body.tunnelId !== expectedTunnelId) {
        stats.rejected += 1
        return deny(res, 403, 'tunnel_mismatch')
      }
      const pwKey = password.derivedKey(expectedTunnelId)
      if (!password.enabled() || !pwKey) {
        stats.rejected += 1
        return deny(res, 503, 'connect_password_not_set')
      }
      const identity = keys.identityById(kid) ?? keys.identity
      const ok = verifyBindProof(pwKey, {
        kid,
        spk: identity.spki,
        cpk: body.pubSpki,
        nonce: challenge.nonce,
        tunnelId: expectedTunnelId,
        auth: 'password',
        proof: unb64u(proof),
      })
      if (!ok) {
        stats.rejected += 1
        const failInfo = recordPasswordFailure(req)
        return sendJson(
          res,
          401,
          {
            error: 'bad_connect_password',
            failures: failInfo.failures,
            ...(failInfo.cooldownSec > 0
              ? {
                cooldownSec: failInfo.cooldownSec,
                retryAfterSec: failInfo.cooldownSec,
                hint: `密码错误，已连续失败 ${failInfo.failures} 次，请冷却 ${failInfo.cooldownSec} 秒后重试`,
              }
              : { remaining: Math.max(0, passwordMaxFailures - failInfo.failures) }),
          },
          failInfo.cooldownSec > 0 ? { 'retry-after': String(failInfo.cooldownSec) } : {},
        )
      }
      clearPasswordFailures(req)
      authorized = true
    } else if (body.auth === 'psk') {
      // 方式 3：持有有效 #k= 加密密钥链接的设备自动升级为非对称不可导出设备凭证
      const { kid, nonce, proof } = body
      if (typeof kid !== 'string' || typeof nonce !== 'string' || typeof proof !== 'string') {
        return sendJson(res, 400, { error: 'bad_request' })
      }
      const challenge = sessions.consumeChallenge(nonce, kid)
      if (!challenge) return deny(res, 401, 'challenge_expired')
      const expectedTunnelId = challenge.tunnelId || tunnelId
      const identity = keys.identityById(kid) ?? keys.identity
      const proofBuf = unb64u(proof)
      for (const candidate of keys.candidates()) {
        if (verifyBindProof(candidate.psk, {
          kid,
          spk: identity.spki,
          cpk: body.pubSpki,
          nonce: challenge.nonce,
          tunnelId: expectedTunnelId,
          auth: 'psk',
          proof: proofBuf,
        })) {
          authorized = true
          break
        }
      }
      if (!authorized) {
        stats.rejected += 1
        return deny(res, 401, 'bad_proof')
      }
    } else {
      return sendJson(res, 400, { error: 'pair_auth_required', hint: 'provide pairCode or zero-knowledge proof' })
    }

    if (!authorized) return deny(res, 401, 'unauthorized')

    let registered
    try {
      registered = credStore.register({
        pubSpki: body.pubSpki,
        tunnelId,
        label: pairLabel,
      })
    } catch (error) {
      return sendJson(res, 400, { error: 'bad_public_key', detail: String(error?.message ?? error) })
    }

    logger.info('v3 device paired', { credId: registered.credId, tunnelId, label: registered.label, remote: clientAddr(req) })
    return sendJson(res, 200, {
      ok: true,
      v: PROTO_VERSION_V3,
      credId: registered.credId,
      tunnelId: registered.tunnelId,
      fingerprint: keys.fingerprint(),
      exp: registered.exp,
    })
  }

  /**
   * 获取一次性随机认证挑战：GET /__dsh/v3/challenge?credId=<credId>
   * 下发 16 字节随机 nonce（2 分钟过期、用完即焚）与服务端 ECDH 公钥 spk。
   */
  function handleV3Challenge(req, res, url) {
    if (req.method !== 'GET') return sendJson(res, 405, { error: 'method_not_allowed' })
    const credId = String(url.searchParams.get('credId') || '').trim()
    if (!credId) return sendJson(res, 400, { error: 'cred_id_required' })
    keys.reload()
    const rec = credStore.get(credId)
    if (!rec) {
      stats.rejected += 1
      return deny(res, 404, 'credential_not_found')
    }
    if (rec.tunnelId !== keys.tunnelId) {
      stats.rejected += 1
      return deny(res, 403, 'tunnel_mismatch')
    }
    const identity = keys.identity
    const challenge = credStore.issueChallenge({
      credId: rec.credId,
      kid: identity.kid,
      spk: identity.spki,
      tunnelId: keys.tunnelId,
    })
    return sendJson(res, 200, {
      ok: true,
      v: PROTO_VERSION_V3,
      credId: rec.credId,
      kid: challenge.kid,
      spk: challenge.spk,
      nonce: challenge.nonce,
      exp: challenge.expiresAt,
      tunnelId: challenge.tunnelId,
      fingerprint: keys.fingerprint(),
      serverTime: Date.now(),
      algo: 'ECDSA-P256-SHA256+ECDH-P256+HKDF-SHA256+AES-256-GCM',
    })
  }

  /**
   * 验证非对称设备签名并派生 E2EE 会话密钥：POST /__dsh/v3/bind
   * 服务端全程只使用注册公钥验签，用完即焚 nonce，随后直接复用 ECDH + HKDF-SHA256 + AES-256-GCM 流量层。
   */
  async function handleV3Bind(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
    if (!sameOrigin(req)) return deny(res, 403, 'bad_origin')
    const body = await readJsonBody(req, 16 * 1024)
    if (!body || body.v !== PROTO_VERSION_V3) return sendJson(res, 400, { error: 'bad_request' })
    const { credId, kid, nonce, ts, cpk, sig } = body
    if (
      typeof credId !== 'string'
      || typeof kid !== 'string'
      || typeof nonce !== 'string'
      || typeof cpk !== 'string'
      || typeof sig !== 'string'
    ) {
      return sendJson(res, 400, { error: 'bad_request' })
    }

    // 1) 立即消费一次性 nonce（用完即焚，重放必失败）
    const challenge = credStore.consumeChallenge(nonce, credId)
    if (!challenge) {
      stats.rejected += 1
      return deny(res, 401, 'challenge_expired')
    }
    if (challenge.kid !== kid) {
      stats.rejected += 1
      return deny(res, 401, 'kid_mismatch')
    }
    keys.reload()
    const expectedTunnelId = challenge.tunnelId || keys.tunnelId
    if (typeof body.tunnelId === 'string' && body.tunnelId.length > 0 && body.tunnelId !== expectedTunnelId) {
      stats.rejected += 1
      return deny(res, 403, 'tunnel_mismatch')
    }

    // 2) 公钥验签（sign(nonce || tunnelId || ts || cpk || spk)）
    const verifyRes = credStore.verifyChallengeSignature({
      credId,
      nonce: challenge.nonce,
      tunnelId: expectedTunnelId,
      ts,
      cpk,
      spk: challenge.spk,
      sig,
    })
    if (!verifyRes.ok) {
      stats.rejected += 1
      logger.warn('v3 bind rejected', { credId, reason: verifyRes.error, remote: clientAddr(req) })
      return deny(res, 401, verifyRes.error)
    }

    // 3) 确保上游 DSH 实时会话就绪（非 DSH 专属节点无需唤醒 DSH 上游）
    if (!cleanAgentType || cleanAgentType === 'dsh') {
      try {
        await upstream.ensure({ force: true })
      } catch (error) {
        logger.warn('e2e v3 bind upstream bootstrap failed', { error: String(error?.message ?? error) })
        if (!resolvedAgentBridge) {
          return sendJson(res, 502, { error: 'upstream_unavailable', detail: String(error?.message ?? error) })
        }
      }
      if (!upstream.ready && !resolvedAgentBridge) {
        return sendJson(res, 502, { error: 'upstream_unavailable' })
      }
    }

    // 4) 复用现有 ECDH P-256 + HKDF-SHA256 + AES-256-GCM 流量层
    const identity = keys.identityById(kid) ?? keys.identity
    let secret
    try {
      secret = sharedSecret(identity.privateJwk, cpk)
    } catch (error) {
      return sendJson(res, 400, { error: 'bad_public_key', detail: String(error?.message ?? error) })
    }
    const sidBuffer = newSessionId()
    const sid = b64u(sidBuffer)
    const derived = deriveKeys({
      secret,
      salt: unb64u(challenge.nonce),
      kid,
      spk: identity.spki,
      cpk,
      sessionId: sidBuffer,
      tunnelId: expectedTunnelId,
    })
    const session = sessions.create({
      sid: sidBuffer,
      kid,
      keys: derived,
      pskKid: credId,
      protoVersion: PROTO_VERSION_V3,
      tunnelId: expectedTunnelId,
      authMode: 'credential',
      remote: clientAddr(req),
      userAgent: req.headers['user-agent'] ?? null,
    })
    res.setHeader('set-cookie', [
      `${SESSION_COOKIE}=${sid}; ${cookieAttributes(req, Math.floor(sessions_ttl / 1000))}`,
      `${PLAIN_COOKIE}=; ${cookieAttributes(req, 0)}`,
    ])
    logger.info('v3 session bound', {
      sid: `${sid.slice(0, 8)}…`,
      credId,
      tunnelId: expectedTunnelId,
      remote: session.remote,
    })
    return sendJson(
      res,
      200,
      {
        ok: true,
        v: PROTO_VERSION_V3,
        sid,
        credId,
        tunnelId: expectedTunnelId,
        auth: 'credential',
        ttl: Math.floor(sessions_ttl / 1000),
        renewAfter: Math.floor((sessions_ttl * 0.7) / 1000),
      },
      { 'cache-control': 'no-store' },
    )
  }

  // ───────────────────────────── 加密数据面 ─────────────────────────────

  function sessionAad(session, direction) {
    return frameAadExtra(direction, session.protoVersion >= PROTO_VERSION_V2 ? session.tunnelId : null)
  }

  async function handleE2E(req, res) {
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' })
    const session = sessionFromRequest(req)
    if (!session) return deny(res, 401, 'no_session')
    if (!sameOrigin(req)) return deny(res, 403, 'bad_origin')
    stats.e2e += 1

    const maxE2eBytes = Math.max(config.e2e.maxFrameBytes, config.proxy.maxBodyBytes ?? 64 * 1024 * 1024)
    const body = await readBody(req, maxE2eBytes)
    stats.bytesIn += body.length
    const decoder = new FrameDecoder({ maxFrameBytes: maxE2eBytes })
    let frames
    try {
      frames = decoder.push(body)
    } catch (error) {
      return deny(res, 400, 'bad_frame', String(error?.message ?? error))
    }
    if (frames.length === 0) return deny(res, 400, 'empty_body')

    const c2sAad = sessionAad(session, 'c2s')
    const s2cAad = sessionAad(session, 's2c')
    const requests = []
    for (const frame of frames) {
      if (!session.c2sWindow.allows(frame.readUInt32BE(2))) continue
      let opened
      try {
        opened = openFrame({ key: session.keys.c2s, sid: session.sid, frame, aadExtra: c2sAad })
      } catch (error) {
        stats.rejected += 1
        return deny(res, 400, 'decrypt_failed', String(error?.message ?? error))
      }
      if (!session.c2sWindow.accept(opened.seq)) continue
      if (opened.type !== FRAME_DATA) continue
      requests.push(opened.plaintext)
    }
    if (requests.length === 0) return deny(res, 400, 'no_data_frame')

    let envelope
    try {
      envelope = JSON.parse(Buffer.concat(requests).toString('utf8'))
    } catch {
      return deny(res, 400, 'bad_envelope')
    }
    if (!validateEnvelope(envelope)) return deny(res, 400, 'bad_envelope')

    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    })
    const crypto = { session, seq: () => sessions.nextSeq(session), closed: false }
    const writeFrame = (type, plaintext) => {
      if (crypto.closed || res.writableEnded) return false
      const frame = sealFrame({
        key: session.keys.s2c,
        sid: session.sid,
        seq: crypto.seq(),
        type,
        plaintext,
        aadExtra: s2cAad,
      })
      const wire = encodeLengthPrefixed(frame)
      const ok = res.write(wire)
      stats.bytesOut += frame.length
      session.bytesOut += frame.length
      return ok
    }
    const finish = (control) => {
      if (crypto.closed) return
      try {
        if (control) writeFrame(FRAME_CLOSE, Buffer.from(JSON.stringify(control)))
      } finally {
        crypto.closed = true
        if (!res.writableEnded) res.end()
      }
    }
    res.on('close', () => {
      crypto.closed = true
    })

    await forwardToUpstream(envelope, {
      session,
      writeFrame,
      finish,
      res,
    })
  }

  const E2E_WS_GZIP_FLAG = 0x10
  const E2E_GZIP_MIN_BYTES = 1024

  function isE2eCompressible(status, headers, rawContentLength) {
    if (status === 101 || status === 204 || status === 205 || status === 304) return false
    if (headers['content-encoding']) return false
    if (Number.isFinite(rawContentLength) && rawContentLength >= 0 && rawContentLength < 512) return false
    const ct = String(headers['content-type'] ?? '').toLowerCase()
    if (!ct || ct.includes('text/event-stream') || ct.includes('application/octet-stream')) return false
    return (
      ct.includes('json')
      || ct.includes('javascript')
      || ct.includes('ecmascript')
      || ct.startsWith('text/')
      || ct.includes('svg')
      || ct.includes('xml')
      || ct.includes('wasm')
    )
  }

  function validateEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object') return false
    const { m, p, h, b, z } = envelope
    if (typeof m !== 'string' || !/^[A-Z]+$/u.test(m)) return false
    if (typeof p !== 'string' || !p.startsWith('/') || p.length > 8192) return false
    if (p.startsWith('//')) return false
    if (h !== undefined && (typeof h !== 'object' || h === null || Array.isArray(h))) return false
    if (h) {
      const names = Object.keys(h)
      if (names.length > 64) return false
      for (const name of names) {
        if (name.length > 128 || !/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/u.test(name)) return false
        const value = h[name]
        if (typeof value !== 'string' && !Array.isArray(value)) return false
      }
    }
    if (b !== undefined && b !== null && typeof b !== 'string') return false
    if (typeof b === 'string' && b.length > Math.ceil((config.proxy.maxBodyBytes * 4) / 3) + 8) return false
    if (z !== undefined && z !== null && z !== 'gzip') return false
    return true
  }

  async function forwardToUpstream(envelope, { session, writeFrame, finish, res }) {
    const method = envelope.m
    let path = envelope.p
    if (resolvedAgentBridge?.isAgentPath(path)) {
      await resolvedAgentBridge.handleHttp(envelope, { session, writeFrame, finish, res }, { scopeAgent: cleanAgentType })
      return
    }
    const clientAcceptsGzip = envelope.z === 'gzip'
    let target = null
    if (path === GATEWAY_PREFIX || path.startsWith(`${GATEWAY_PREFIX}/`)) {
      const parsedGw = new URL(path, 'http://gateway.invalid')
      const rewritten = rewriteGatewayUrl(parsedGw)
      if (!gatewayPathAllowed(rewritten.pathname, method)) {
        stats.rejected += 1
        writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({ s: 403, h: { 'content-type': 'application/json; charset=utf-8' } })))
        writeFrame(FRAME_DATA, Buffer.from(JSON.stringify({ error: 'forbidden', hint: 'only screen stream / preview / state are exposed' })))
        finish({ t: 'end' })
        return
      }
      path = `${rewritten.pathname}${rewritten.search}`
      target = gatewayTarget
      await ensureVirtualScreenReady()
    } else if (hostScreenTarget && path.startsWith(HOST_SCREEN_PREFIX)) {
      target = hostScreenTarget
    } else if (cleanAgentType && cleanAgentType !== 'dsh') {
      stats.rejected += 1
      writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({ s: 403, h: { 'content-type': 'application/json; charset=utf-8' } })))
      writeFrame(FRAME_DATA, Buffer.from(JSON.stringify({ error: 'agent_scope_mismatch', agentType: cleanAgentType })))
      finish({ t: 'end' })
      return
    }
    const headers = scrubUpstreamHeaders(envelope.h ?? {}, { method, target })
    if (hostScreenTarget && target === hostScreenTarget) {
      headers[HOST_SCREEN_TOKEN_HEADER] = hostScreenToken
    }
    const bodyBuffer = typeof envelope.b === 'string' && envelope.b.length > 0 ? unb64u(envelope.b) : null
    const dstHost = target ? target.host : upstream.info.host
    const dstPort = target ? target.port : upstream.info.port

    const upstreamReq = http.request(
      {
        host: dstHost,
        port: dstPort,
        method,
        path,
        headers,
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode ?? 502
        const responseHeaders = cleanResponseHeaders(upstreamRes.headers)
        const rawLen = Number(upstreamRes.headers['content-length'])
        const useGzip = clientAcceptsGzip && method !== 'HEAD' && isE2eCompressible(status, responseHeaders, rawLen)
        const meta = { s: status, h: responseHeaders }
        if (useGzip) meta.z = 'gzip'
        const renewal = session.authMode === 'psk' ? sessions.takeRenewal(session, session.pskKid) : null
        if (renewal) meta.renew = renewal
        const primary = writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify(meta)))
        let closed = false
        let gzipStream = null
        const abort = () => {
          closed = true
          try { gzipStream?.destroy() } catch {}
          upstreamRes.destroy()
        }
        res.on('close', abort)
        if (!target && (status === 401 || status === 403)) {
          upstream.onUnauthorized().catch((error) => logger.warn('upstream rebootstrap failed', { error: String(error?.message ?? error) }))
        }
        if (useGzip) {
          gzipStream = createGzip({ level: 1 })
          gzipStream.on('data', (gzChunk) => {
            if (closed) return
            if (!writeFrame(FRAME_DATA, gzChunk)) {
              gzipStream.pause()
              res.once('drain', () => { if (!closed) gzipStream?.resume() })
            }
          })
          gzipStream.on('end', () => {
            finish({ t: 'end' })
          })
          gzipStream.on('error', (error) => {
            finish({ t: 'error', message: String(error?.message ?? error) })
          })
          upstreamRes.on('data', (chunk) => {
            if (closed) return
            session.bytesIn += chunk.length
            if (!gzipStream.write(chunk)) {
              upstreamRes.pause()
              gzipStream.once('drain', () => { if (!closed) upstreamRes.resume() })
            }
          })
          upstreamRes.on('end', () => {
            if (!closed) gzipStream.end()
          })
          upstreamRes.on('error', (error) => {
            try { gzipStream.destroy() } catch {}
            finish({ t: 'error', message: String(error?.message ?? error) })
          })
        } else {
          upstreamRes.on('data', (chunk) => {
            if (closed) return
            if (!writeFrame(FRAME_DATA, chunk)) {
              upstreamRes.pause()
              res.once('drain', () => upstreamRes.resume())
            }
            session.bytesIn += chunk.length
          })
          upstreamRes.on('end', () => {
            finish({ t: 'end' })
          })
          upstreamRes.on('error', (error) => {
            finish({ t: 'error', message: String(error?.message ?? error) })
          })
        }
        if (!primary) upstreamRes.pause()
      },
    )
    upstreamReq.on('error', (error) => {
      stats.errors += 1
      if (!target) {
        // 上游端口变化或 DSH 重启导致连接失败时，后台重新探测最新端口与 cookie
        ensureUpstreamWithBackoff().catch(() => {})
      }
      writeFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({ s: 502, h: { 'content-type': 'text/plain; charset=utf-8' } })))
      writeFrame(FRAME_DATA, Buffer.from(`upstream error: ${String(error?.message ?? error)}\n`))
      finish({ t: 'error', message: `upstream: ${String(error?.message ?? error)}` })
    })
    if (bodyBuffer) upstreamReq.end(bodyBuffer)
    else upstreamReq.end()
  }

  function handleLink(req, res) {
    const session = sessionFromRequest(req)
    if (!session) return deny(res, 401, 'no_session')
    const base = publicBaseUrl(req)
    const active = keys.activePsk()
    sendJson(res, 200, {
      link: keys.link(base),
      kid: active?.kid ?? null,
      expiresAt: active ? new Date(active.expiresAt).toISOString() : null,
      session: { sid: `${session.sidB64.slice(0, 8)}…`, kid: session.pskKid },
    })
  }

  // ───────────────────────────── 静态转发 ─────────────────────────────

  function proxyStatic(req, res, url, { retried = false, injectE2eShim = true, target = null } = {}) {
    const headers = scrubUpstreamHeaders(req.headers, { method: req.method, raw: true, target })
    const upstreamHost = target ? target.host : upstream.info.host
    const upstreamPort = target ? target.port : upstream.info.port
    const upstreamReq = http.request(
      {
        host: upstreamHost,
        port: upstreamPort,
        method: req.method,
        path: `${url.pathname}${url.search}`,
        headers,
      },
      (upstreamRes) => {
        const status = upstreamRes.statusCode ?? 502
        if (!target && (status === 401 || status === 403) && !retried && (req.method === 'GET' || req.method === 'HEAD')) {
          upstreamRes.resume()
          upstream
            .onUnauthorized()
            .then(() => proxyStatic(req, res, url, { retried: true, injectE2eShim, target }))
            .catch((error) => {
              stats.errors += 1
              if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
              if (!res.writableEnded) res.end(`upstream auth refresh failed: ${String(error?.message ?? error)}\n`)
            })
          return
        }
        if (!target && (status === 401 || status === 403)) {
          upstream.onUnauthorized().catch((error) => logger.warn('upstream rebootstrap failed', { error: String(error?.message ?? error) }))
        }
        const outHeaders = cleanResponseHeaders(upstreamRes.headers)
        const contentType = String(outHeaders['content-type'] ?? '')
        const isHtml = contentType.includes('text/html')
        if (!isHtml || !injectE2eShim) {
          if (isHtml) outHeaders['cache-control'] = 'no-store'
          res.writeHead(status, outHeaders)
          upstreamRes.pipe(res)
          return
        }
        const chunks = []
        let size = 0
        upstreamRes.on('data', (chunk) => {
          size += chunk.length
          if (size > 8 * 1024 * 1024) {
            req.destroy()
            return
          }
          chunks.push(chunk)
        })
        upstreamRes.on('end', () => {
          const html = injectShim(Buffer.concat(chunks).toString('utf8'))
          delete outHeaders['content-length']
          outHeaders['cache-control'] = 'no-store'
          res.writeHead(status, outHeaders)
          res.end(html)
        })
      },
    )
    upstreamReq.on('error', (error) => {
      stats.errors += 1
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
      if (!res.writableEnded) res.end(`upstream error: ${String(error?.message ?? error)}\n`)
    })
    res.on('close', () => {
      if (!upstreamReq.destroyed && !res.writableEnded) upstreamReq.destroy()
    })
    req.pipe(upstreamReq)
  }

  function injectShim(html) {
    if (!config.e2e.enabled || html.includes(E2E_PREFIX + '/shim.js')) return html
    const tag = `<script src="${E2E_PREFIX}/shim.js?v=${shimBuild}" data-dsh-remote="e2e"></script>`
    if (/<head[^>]*>/iu.test(html)) return html.replace(/<head[^>]*>/iu, (match) => `${match}${tag}`)
    return `${tag}${html}`
  }

  // ───────────────────────────── WebSocket 桥 ─────────────────────────────

  async function handleUpgrade(req, socket, head) {
    const url = new URL(normalizePath(req.url), 'http://relay.invalid')
    // /gw/* —— 直连本机 botscreen 网关的 WS（画面下行 + 输入上行同链），不经过 DSH 主进程
    if (url.pathname.startsWith(`${GATEWAY_PREFIX}/`)) {
      if (isStrictE2e()) {
        stats.rejected += 1
        socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
        return
      }
      const plain = plainSessionFromRequest(req)
      const session = sessionFromRequest(req, url)
      if (!plain && !session) {
        socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n')
        return
      }
      const targetPath = url.pathname.slice(GATEWAY_PREFIX.length)
      if (!gatewayPathAllowed(targetPath, 'GET')) {
        socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
        return
      }
      await ensureVirtualScreenReady()
      await bridgePlainWebSocket(req, socket, head, `${targetPath}${url.search}`, plain, gatewayTarget)
      return
    }
    if (!url.pathname.startsWith(`${E2E_PREFIX}/`)) {
      if (isStrictE2e()) {
        stats.rejected += 1
        socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
        return
      }
      // App / 明文通道：直通上游 WS（cookie 由 relay 注入）
      const plain = plainSessionFromRequest(req)
      if (!plain) {
        socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n')
        return
      }
      if (!sameOrigin(req)) {
        socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
        return
      }
      await bridgePlainWebSocket(req, socket, head, `${url.pathname}${url.search}`, plain)
      return
    }
    if (url.pathname !== `${E2E_PREFIX}/ws`) {
      socket.end('HTTP/1.1 404 Not Found\r\n\r\n')
      return
    }
    const session = sessionFromRequest(req, url)
    if (!session) {
      socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n')
      return
    }
    if (!sameOrigin(req)) {
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
      return
    }
    const wsMaxPayload = Math.max(config.e2e.maxFrameBytes, 64 * 1024 * 1024)
    const client = acceptUpgrade(req, socket, head, { maxPayload: wsMaxPayload })
    if (!client) return
    stats.ws += 1
    const channelId = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`
    const openedAt = Date.now()
    const sidShort = session.sidB64.slice(0, 8)
    session.channels.set(channelId, { client, targetPath: null, openedAt, bytesIn: 0, bytesOut: 0 })
    logger.info('e2e ws open', { sid: sidShort, channelId, channels: session.channels.size, remote: clientAddr(req) })
    client.on('close', (code, reason) => {
      session.channels.delete(channelId)
      logger.info('e2e ws close', {
        sid: sidShort,
        channelId,
        code,
        reason: String(reason ?? ''),
        livedMs: Date.now() - openedAt,
        channels: session.channels.size,
      })
    })
    bridgeWebSocket(session, client, wsMaxPayload, channelId)
  }

  function bridgeWebSocket(session, client, wsMaxPayload = config.e2e.maxFrameBytes, channelId = 'unknown') {
    const decoder = new FrameDecoder({ maxFrameBytes: wsMaxPayload })
    const c2sAad = sessionAad(session, 'c2s')
    const s2cAad = sessionAad(session, 's2c')
    const channel = session.channels?.get(channelId)
    const sidShort = session.sidB64.slice(0, 8)
    const openedAt = channel?.openedAt ?? Date.now()
    let channelTargetPath = channel?.targetPath ?? null
    let upstreamWs = null
    let agentHandler = null
    let upstreamInitStarted = false
    let upstreamOpened = false
    let upstreamOpenedAt = 0
    let upstreamLastActivityAt = 0
    let upstreamKeepaliveTimer = null
    let pingSent = 0
    let missingPong = 0
    let wsCompress = false
    const queue = []
    let closed = false

    const sendControl = (obj, onFlushed = null) => {
      if (client.closed) {
        if (typeof onFlushed === 'function') onFlushed()
        return false
      }
      const frame = sealFrame({
        key: session.keys.s2c,
        sid: session.sid,
        seq: sessions.nextSeq(session),
        type: FRAME_CONTROL,
        plaintext: Buffer.from(JSON.stringify(obj)),
        aadExtra: s2cAad,
      })
      const ok = client.sendBinary(encodeLengthPrefixed(frame), onFlushed)
      if (ok && channel) channel.bytesOut += frame.length
      if (!ok && typeof onFlushed === 'function') onFlushed()
      return ok
    }
    const sendData = (opcode, payload, type = FRAME_DATA) => {
      if (closed || client.closed) return false
      let wireOpcode = opcode
      let wirePayload = payload
      // E2EE WS 内层极速压缩：大文本 JSON 帧（如会话历史 snapshot）先 gzip 再加密，显著提速国内跨境弱网
      if (wsCompress && opcode === 0x1 && payload.length >= E2E_GZIP_MIN_BYTES) {
        try {
          const compressed = gzipSync(payload, { level: 1 })
          if (compressed.length < payload.length) {
            wireOpcode = opcode | E2E_WS_GZIP_FLAG
            wirePayload = compressed
          }
        } catch {}
      }
      const plaintext = Buffer.concat([Buffer.from([wireOpcode]), wirePayload])
      const frame = sealFrame({
        key: session.keys.s2c,
        sid: session.sid,
        seq: sessions.nextSeq(session),
        type,
        plaintext,
        aadExtra: s2cAad,
      })
      const ok = client.sendBinary(encodeLengthPrefixed(frame))
      if (ok && channel) channel.bytesOut += frame.length
      return ok
    }
    const shutdown = (code = 1000, reason = 'relay closed', finalControl = null) => {
      if (closed) return
      closed = true
      if (upstreamKeepaliveTimer) {
        clearInterval(upstreamKeepaliveTimer)
        upstreamKeepaliveTimer = null
      }
      session.sockets?.delete(shutdown)
      logger.info?.('e2e ws shutdown', {
        sid: sidShort,
        channelId,
        code,
        reason,
        targetPath: channelTargetPath,
        livedMs: Date.now() - openedAt,
        upstreamClosed: Boolean(upstreamWs?.closed),
        channels: session.channels?.size ?? 0,
      })
      try {
        agentHandler?.close?.()
      } catch {}
      agentHandler = null
      try {
        upstreamWs?.close(code, reason)
      } catch {}
      if (finalControl && !client.closed) {
        let settled = false
        let flushTimer = null
        const closeClient = () => {
          if (settled) return
          settled = true
          if (flushTimer) clearTimeout(flushTimer)
          try { client.close(code, reason) } catch {}
        }
        flushTimer = setTimeout(() => {
          logger.warn?.('e2e ws close frame flush timeout', {
            sid: sidShort,
            channelId,
            code,
            reason,
            targetPath: channelTargetPath,
          })
          closeClient()
        }, 300)
        flushTimer.unref?.()
        if (!sendControl(finalControl, closeClient)) closeClient()
      } else {
        try { client.close(code, reason) } catch {}
      }
    }
    session.sockets?.add(shutdown)

    const openUpstream = async (init) => {
      if (upstreamInitStarted) return
      upstreamInitStarted = true
      wsCompress = init?.z === 'gzip'
      const rawTargetPath = typeof init?.p === 'string' && init.p.startsWith('/') ? init.p : '/'
      if (resolvedAgentBridge?.isAgentPath(rawTargetPath)) {
        channelTargetPath = rawTargetPath
        if (channel) channel.targetPath = rawTargetPath
        agentHandler = resolvedAgentBridge.handleWs(rawTargetPath, { sendControl, sendData, shutdown }, { ...init, scopeAgent: cleanAgentType })
        for (const item of queue.splice(0)) {
          agentHandler?.onClientMessage?.(item.opcode, item.payload)
        }
        return
      }
      const isGatewayWs = rawTargetPath.startsWith(`${GATEWAY_PREFIX}/`)
      const isHostScreenWs = Boolean(hostScreenTarget && rawTargetPath.startsWith(HOST_SCREEN_PREFIX))
      let targetPath = rawTargetPath
      let wsTarget = null
      if (isGatewayWs) {
        const parsedGw = new URL(rawTargetPath, 'http://gateway.invalid')
        const rewritten = parsedGw.pathname.slice(GATEWAY_PREFIX.length)
        if (!gatewayPathAllowed(rewritten, 'GET')) {
          sendControl({ t: 'error', message: 'forbidden gateway ws path' })
          shutdown(1008, 'forbidden')
          return
        }
        targetPath = `${rewritten}${parsedGw.search}`
        wsTarget = gatewayTarget
        await ensureVirtualScreenReady()
      } else if (isHostScreenWs) {
        wsTarget = hostScreenTarget
      } else if (cleanAgentType && cleanAgentType !== 'dsh') {
        sendControl({ t: 'error', message: `agent_scope_mismatch: ${cleanAgentType}` })
        shutdown(1008, 'agent scope mismatch')
        return
      }
      channelTargetPath = targetPath
      if (channel) channel.targetPath = targetPath
      if (!wsTarget && !upstream.ready) {
        await ensureUpstreamWithBackoff().catch(() => {})
      }
      const buildTarget = () => (wsTarget
        ? `${wsTarget === gatewayTarget ? gatewayWsBase : `ws://${wsTarget.host}:${wsTarget.port}`}${targetPath}`
        : `ws://${upstream.info.host}:${upstream.info.port}${targetPath}`)
      const headers = scrubUpstreamHeaders(init?.h ?? {}, { method: 'GET', ws: true, target: wsTarget })
      if (wsTarget === hostScreenTarget) headers[HOST_SCREEN_TOKEN_HEADER] = hostScreenToken
      const renewal = session.authMode === 'psk' ? sessions.takeRenewal(session, session.pskKid) : null
      if (renewal) sendControl({ t: 'rotate', renew: renewal })
      let target = buildTarget()
      try {
        upstreamWs = await connectWebSocket(target, { headers, maxPayload: wsMaxPayload })
      } catch (error) {
        const msg = String(error?.message ?? error)
        const shouldRefreshUpstream = !wsTarget && /\b(401|403)\b|ECONNREFUSED|ECONNRESET|ETIMEDOUT/i.test(msg)
        if (shouldRefreshUpstream) {
          if (/\b(401|403)\b/.test(msg)) {
            await upstream.onUnauthorized().catch(() => {})
          } else {
            await ensureUpstreamWithBackoff().catch(() => {})
          }
          const retryHeaders = scrubUpstreamHeaders(init?.h ?? {}, { method: 'GET', ws: true })
          if (wsTarget === hostScreenTarget) retryHeaders[HOST_SCREEN_TOKEN_HEADER] = hostScreenToken
          target = buildTarget()
          try {
            upstreamWs = await connectWebSocket(target, { headers: retryHeaders, maxPayload: wsMaxPayload })
          } catch (retryError) {
            logger.warn?.('upstream ws failed after refresh', {
              sid: sidShort,
              channelId,
              targetPath: channelTargetPath,
              error: String(retryError?.message ?? retryError),
              target,
            })
            sendControl({ t: 'error', message: `upstream ws: ${String(retryError?.message ?? retryError)}` })
            shutdown(1011, 'upstream failed')
            return
          }
        } else {
          logger.warn?.('upstream ws failed', {
            sid: sidShort,
            channelId,
            targetPath: channelTargetPath,
            error: msg,
            target,
          })
          sendControl({ t: 'error', message: `upstream ws: ${msg}` })
          shutdown(1011, 'upstream failed')
          return
        }
      }
      if (closed) {
        try { upstreamWs?.close(1000, 'relay closed') } catch {}
        return
      }
      upstreamOpened = true
      upstreamOpenedAt = Date.now()
      upstreamLastActivityAt = upstreamOpenedAt
      missingPong = 0
      upstreamWs.on('message', (payload, isText) => {
        if (closed) return
        upstreamLastActivityAt = Date.now()
        missingPong = 0
        sendData(isText ? 0x1 : 0x2, payload)
      })
      upstreamWs.on('pong', () => {
        upstreamLastActivityAt = Date.now()
        missingPong = 0
      })
      upstreamWs.on('close', (code, reason) => {
        if (closed) return
        const reasonStr = String(reason ?? '')
        logger.info?.('e2e upstream ws close', {
          sid: sidShort,
          channelId,
          targetPath: channelTargetPath,
          code,
          reason: reasonStr,
          livedMs: Date.now() - upstreamOpenedAt,
        })
        shutdown(code === 1005 ? 1000 : code, reasonStr, {
          t: 'close',
          code,
          reason: reasonStr,
          channel: channelId,
          ts: Date.now(),
        })
      })
      upstreamWs.on('error', (error) => {
        if (closed) return
        logger.warn?.('e2e upstream ws error', {
          sid: sidShort,
          channelId,
          targetPath: channelTargetPath,
          error: String(error?.message ?? error),
        })
        sendControl({ t: 'error', message: String(error?.message ?? error) })
      })
      upstreamWs.on('ping', (payload) => {
        if (closed) return
        upstreamLastActivityAt = Date.now()
        missingPong = 0
        client.ping(payload)
      })
      // 本机上游 WS 保活：以「连续 3 次 ping 未收到任何帧/pong」判死，而不是把空闲直接当死连接
      upstreamKeepaliveTimer = setInterval(() => {
        if (closed || !upstreamWs) return
        if (upstreamWs.closed) {
          logger.warn?.('upstream ws already closed', {
            sid: sidShort,
            channelId,
            targetPath: channelTargetPath,
            idleMs: Date.now() - upstreamLastActivityAt,
          })
          shutdown(1011, 'upstream closed', {
            t: 'close',
            code: 1011,
            reason: 'upstream closed',
            channel: channelId,
            ts: Date.now(),
          })
          return
        }
        const idleMs = Date.now() - upstreamLastActivityAt
        if (idleMs < 15_000) return
        let pingOk = false
        try { pingOk = upstreamWs.ping() } catch (error) {
          logger.warn?.('upstream ws ping failed', {
            sid: sidShort,
            channelId,
            targetPath: channelTargetPath,
            error: String(error?.message ?? error),
          })
        }
        if (!pingOk) {
          logger.warn?.('upstream ws ping write failed', {
            sid: sidShort,
            channelId,
            targetPath: channelTargetPath,
            idleMs,
            missingPong,
          })
          shutdown(1011, 'upstream timeout', {
            t: 'close',
            code: 1011,
            reason: 'upstream timeout',
            channel: channelId,
            ts: Date.now(),
          })
          return
        }
        pingSent += 1
        missingPong += 1
        logger.info?.('e2e upstream ws ping', {
          sid: sidShort,
          channelId,
          targetPath: channelTargetPath,
          idleMs,
          pingSent,
          missingPong,
        })
        if (missingPong >= 3) {
          logger.warn?.('upstream ws keepalive timeout', {
            sid: sidShort,
            channelId,
            targetPath: channelTargetPath,
            idleMs,
            missingPong,
            pingSent,
          })
          shutdown(1011, 'upstream timeout', {
            t: 'close',
            code: 1011,
            reason: 'upstream timeout',
            channel: channelId,
            ts: Date.now(),
          })
        }
      }, 15_000)
      upstreamKeepaliveTimer.unref?.()
      for (const item of queue.splice(0)) deliverUpstream(item)
    }

    const deliverUpstream = (message) => {
      if (closed) return
      if (agentHandler) {
        agentHandler.onClientMessage?.(message.opcode, message.payload)
        return
      }
      if (!upstreamWs) {
        queue.push(message)
        return
      }
      if (upstreamWs.closed) {
        logger.warn?.('upstream ws closed before client frame', {
          sid: sidShort,
          channelId,
          targetPath: channelTargetPath,
        })
        shutdown(1011, 'upstream closed', {
          t: 'close',
          code: 1011,
          reason: 'upstream closed',
          channel: channelId,
          ts: Date.now(),
        })
        return
      }
      const ok = message.opcode === 0x1
        ? upstreamWs.sendText(message.payload)
        : upstreamWs.sendBinary(message.payload)
      if (!ok) {
        logger.warn?.('upstream ws write failed', {
          sid: sidShort,
          channelId,
          targetPath: channelTargetPath,
          opcode: message.opcode,
          bytes: message.payload?.length ?? 0,
        })
        shutdown(1011, 'upstream write failed', {
          t: 'close',
          code: 1011,
          reason: 'upstream write failed',
          channel: channelId,
          ts: Date.now(),
        })
      }
    }

    client.on('message', (payload, isText) => {
      if (closed) return
      if (channel) channel.bytesIn += payload?.length ?? 0
      if (isText) {
        // 明文控制帧只允许出现在上游就绪前；其它一律拒绝，避免绕过加密
        return
      }
      let frames
      try {
        frames = decoder.push(payload)
      } catch (error) {
        sendControl({ t: 'error', message: String(error?.message ?? error) })
        shutdown(1002, 'bad frame')
        return
      }
      for (const frame of frames) {
        if (!session.c2sWindow.allows(frame.readUInt32BE(2))) continue
        let opened
        try {
          opened = openFrame({ key: session.keys.c2s, sid: session.sid, frame, aadExtra: c2sAad })
        } catch (error) {
          sendControl({ t: 'error', message: 'decrypt failed' })
          shutdown(1002, 'decrypt failed')
          return
        }
        if (!session.c2sWindow.accept(opened.seq)) continue
        if (opened.type === FRAME_CONTROL) {
          let init
          try {
            init = JSON.parse(opened.plaintext.toString('utf8'))
          } catch {
            continue
          }
          if (init?.t === 'init' && !upstreamInitStarted) openUpstream(init)
          else if (init?.t === 'ping') {
            // 端到端探活：若上游已断开则立即下发 close 通知客户端重连，不伪装成 pong
            if (upstreamOpened && (!upstreamWs || upstreamWs.closed)) {
              logger.warn?.('upstream ws closed on client ping', {
                sid: sidShort,
                channelId,
                targetPath: channelTargetPath,
              })
              shutdown(1011, 'upstream closed', {
                t: 'close',
                code: 1011,
                reason: 'upstream closed',
                channel: channelId,
                ts: Date.now(),
              })
              return
            }
            if (upstreamWs && !upstreamWs.closed && Date.now() - upstreamLastActivityAt >= 10_000) {
              try { upstreamWs.ping() } catch {}
            }
            sendControl({
              t: 'pong',
              ...(init?.ts !== undefined ? { ts: init.ts } : {}),
              upstream: Boolean(agentHandler || (upstreamWs && !upstreamWs.closed)),
            })
          }
          else if (init?.t === 'close') shutdown(1000, 'client closed')
          continue
        }
        if (opened.type === FRAME_DATA) {
          const rawOpcode = opened.plaintext[0]
          const isCompressed = Boolean(rawOpcode & E2E_WS_GZIP_FLAG)
          const opcode = rawOpcode & 0x0f
          let msgPayload = opened.plaintext.subarray(1)
          if (isCompressed) {
            try {
              msgPayload = gunzipSync(msgPayload)
            } catch {
              sendControl({ t: 'error', message: 'ws gunzip failed' })
              shutdown(1002, 'gunzip failed')
              return
            }
          }
          deliverUpstream({ opcode, payload: msgPayload })
        }
      }
    })

    client.on('close', (code, reason) => {
      shutdown(code === 1005 ? 1000 : code, String(reason ?? 'client closed'))
    })
    client.on('error', (error) => {
      logger.warn?.('e2e ws client error', {
        sid: sidShort,
        channelId,
        targetPath: channelTargetPath,
        error: String(error?.message ?? error),
      })
      shutdown(1011, 'client error')
    })
  }

  /** App / 明文通道的 WS 直通：cookie 注入后把帧原样搬运，不做 L7 解析。 */
  async function bridgePlainWebSocket(req, socket, head, pathQuery, plainEntry = null, wsTarget = null) {
    const plainMaxPayload = Math.max(config.proxy.maxBodyBytes ?? 64 * 1024 * 1024, config.e2e.maxFrameBytes)
    const client = acceptUpgrade(req, socket, head, { maxPayload: plainMaxPayload })
    if (!client) return
    const openedAt = Date.now()
    const headers = scrubUpstreamHeaders(req.headers, { method: 'GET', ws: true, target: wsTarget })
    const target = wsTarget
      ? `${gatewayWsBase}${pathQuery}`
      : `ws://${upstream.info.host}:${String(upstream.info.port)}${pathQuery}`
    const queue = []
    let upstreamWs = null
    let upstreamLastActivityAt = 0
    let upstreamKeepaliveTimer = null
    let missingPong = 0
    let closed = false
    logger.info?.('plain ws open', { path: pathQuery, target, remote: clientAddr(req) })
    const shutdown = (code = 1000, reason = 'relay closed') => {
      if (closed) return
      closed = true
      if (upstreamKeepaliveTimer) {
        clearInterval(upstreamKeepaliveTimer)
        upstreamKeepaliveTimer = null
      }
      plainEntry?.sockets?.delete(shutdown)
      logger.info?.('plain ws shutdown', {
        path: pathQuery,
        code,
        reason,
        livedMs: Date.now() - openedAt,
        upstreamClosed: Boolean(upstreamWs?.closed),
      })
      try {
        upstreamWs?.close(code, reason)
      } catch {}
      try {
        client.close(code, reason)
      } catch {}
    }
    plainEntry?.sockets?.add(shutdown)
    client.on('message', (payload, isText) => {
      if (closed) return
      if (!upstreamWs) {
        queue.push({ payload, isText })
        return
      }
      if (upstreamWs.closed) {
        shutdown(1011, 'upstream closed')
        return
      }
      const ok = isText ? upstreamWs.sendText(payload) : upstreamWs.sendBinary(payload)
      if (!ok) shutdown(1011, 'upstream write failed')
    })
    client.on('ping', (payload) => upstreamWs?.ping(payload))
    client.on('close', (code, reason) => shutdown(code === 1005 ? 1000 : code, String(reason ?? 'client closed')))
    client.on('error', (error) => {
      logger.warn?.('plain ws client error', { path: pathQuery, error: String(error?.message ?? error) })
      shutdown(1011, 'client error')
    })
    try {
      upstreamWs = await connectWebSocket(target, { headers, maxPayload: plainMaxPayload })
    } catch (error) {
      const msg = String(error?.message ?? error)
      const shouldRefreshUpstream = !wsTarget && /\b(401|403)\b|ECONNREFUSED|ECONNRESET|ETIMEDOUT/i.test(msg)
      if (shouldRefreshUpstream) {
        if (/\b(401|403)\b/.test(msg)) {
          await upstream.onUnauthorized().catch(() => {})
        } else {
          await ensureUpstreamWithBackoff().catch(() => {})
        }
        const retryHeaders = scrubUpstreamHeaders(req.headers, { method: 'GET', ws: true })
        const retryTarget = wsTarget
          ? `${gatewayWsBase}${pathQuery}`
          : `ws://${upstream.info.host}:${String(upstream.info.port)}${pathQuery}`
        try {
          upstreamWs = await connectWebSocket(retryTarget, { headers: retryHeaders, maxPayload: plainMaxPayload })
        } catch (retryError) {
          stats.errors += 1
          logger.warn?.('plain ws upstream failed after refresh', {
            path: pathQuery,
            error: String(retryError?.message ?? retryError),
            target: retryTarget,
          })
          shutdown(1011, 'upstream failed')
          return
        }
      } else {
        stats.errors += 1
        logger.warn?.('plain ws upstream failed', { path: pathQuery, error: msg, target })
        shutdown(1011, 'upstream failed')
        return
      }
    }
    if (closed) {
      try { upstreamWs?.close(1000, 'relay closed') } catch {}
      return
    }
    stats.ws += 1
    upstreamLastActivityAt = Date.now()
    missingPong = 0
    upstreamWs.on('message', (payload, isText) => {
      if (closed) return
      upstreamLastActivityAt = Date.now()
      missingPong = 0
      if (isText) client.sendText(payload)
      else client.sendBinary(payload)
    })
    upstreamWs.on('pong', () => {
      upstreamLastActivityAt = Date.now()
      missingPong = 0
    })
    upstreamWs.on('close', (code, reason) => {
      if (closed) return
      const reasonStr = String(reason ?? '')
      logger.info?.('plain ws upstream close', {
        path: pathQuery,
        code,
        reason: reasonStr,
        livedMs: Date.now() - openedAt,
      })
      shutdown(code === 1005 ? 1000 : code, reasonStr)
    })
    upstreamWs.on('error', (error) => {
      if (closed) return
      logger.warn?.('plain ws upstream error', { path: pathQuery, error: String(error?.message ?? error), target })
      shutdown(1011, 'upstream error')
    })
    upstreamWs.on('ping', (payload) => {
      if (closed) return
      upstreamLastActivityAt = Date.now()
      missingPong = 0
      client.ping(payload)
    })
    upstreamKeepaliveTimer = setInterval(() => {
      if (closed || !upstreamWs) return
      if (upstreamWs.closed) {
        logger.warn?.('plain ws upstream already closed', { path: pathQuery })
        shutdown(1011, 'upstream closed')
        return
      }
      const idleMs = Date.now() - upstreamLastActivityAt
      if (idleMs < 15_000) return
      let pingOk = false
      try { pingOk = upstreamWs.ping() } catch {}
      if (!pingOk) {
        logger.warn?.('plain ws ping write failed', { path: pathQuery, idleMs, missingPong })
        shutdown(1011, 'upstream timeout')
        return
      }
      missingPong += 1
      if (missingPong >= 3) {
        logger.warn?.('plain ws keepalive timeout', { path: pathQuery, idleMs, missingPong })
        shutdown(1011, 'upstream timeout')
      }
    }, 15_000)
    upstreamKeepaliveTimer.unref?.()
    for (const item of queue.splice(0)) {
      if (item.isText) upstreamWs.sendText(item.payload)
      else upstreamWs.sendBinary(item.payload)
    }
  }

  // ───────────────────────────── 辅助 ─────────────────────────────

  function scrubUpstreamHeaders(input, { method, raw = false, ws = false, target = null } = {}) {
    const out = {}
    for (const [name, value] of Object.entries(input ?? {})) {
      const key = name.toLowerCase()
      if (HOP_BY_HOP.has(key) || DROP_REQUEST.has(key)) continue
      if (key === 'cookie' || key === 'authorization') continue
      if (value === undefined || value === null) continue
      out[key] = value
    }
    const dstHost = target ? target.host : upstream.info.host
    const dstPort = target ? target.port : upstream.info.port
    if (target) {
      if (target.adminToken) out['x-admin-token'] = target.adminToken
    } else if (upstream.info.cookie) {
      out.cookie = upstream.info.cookie
    }
    out.host = `${dstHost}:${String(dstPort)}`
    out.origin = `http://${dstHost}:${String(dstPort)}`
    if (out.referer !== undefined) {
      try {
        const parsed = new URL(String(out.referer))
        out.referer = `http://${dstHost}:${String(dstPort)}${parsed.pathname}${parsed.search}`
      } catch {
        delete out.referer
      }
    }
    if (ws) {
      out.connection = 'Upgrade'
      out.upgrade = 'websocket'
    }
    if (!raw) delete out['accept-encoding']
    return out
  }

  function cleanResponseHeaders(headers) {
    const out = {}
    for (const [name, value] of Object.entries(headers ?? {})) {
      const key = name.toLowerCase()
      if (STRIP_RESPONSE.has(key)) continue
      if (value === undefined) continue
      out[key] = value
    }
    out['x-frame-options'] = 'DENY'
    out['referrer-policy'] = 'no-referrer'
    return out
  }

  function sameOrigin(req) {
    const origin = req.headers.origin
    if (!origin) return true
    try {
      const parsed = new URL(String(origin))
      const host = String(req.headers['x-forwarded-host'] ?? req.headers.host ?? '')
      return parsed.host === host
    } catch {
      return false
    }
  }

  function publicBaseUrl(req) {
    if (config.proxy.publicUrl) return config.proxy.publicUrl.replace(/\/+$/, '')
    const host = String(req.headers['x-forwarded-host'] ?? req.headers.host ?? `127.0.0.1:${String(config.listen.port)}`)
    const proto = isSecureRequest(req) ? 'https' : 'http'
    return `${proto}://${host}`
  }

  function wantsHtml(req) {
    const accept = String(req.headers.accept ?? '')
    return req.method === 'GET' && (accept.includes('text/html') || req.headers['sec-fetch-mode'] === 'navigate')
  }

  function clientAddr(req) {
    return String(req.headers['cf-connecting-ip'] ?? req.socket.remoteAddress ?? '')
  }

  // ───────────────────────────── 页面 / 响应 ─────────────────────────────

  function sendShim(req, res) {
    // 不协商缓存：shim 是安全边界的一部分，升级后必须立即生效
    res.writeHead(200, {
      'content-type': 'text/javascript; charset=utf-8',
      'content-length': Buffer.byteLength(shim),
      'cache-control': 'no-store, max-age=0',
      'x-shim-build': shimBuild,
      'x-content-type-options': 'nosniff',
    })
    res.end(shim)
  }

  function sendUnlockPage(req, res) {
    const pwEnabled = Boolean(password.enabled())
    const bodyContent = pwEnabled
      ? `<h1>DSH 端到端加密 · 设备认证</h1>
<p>首次接入请输入连接密码或一次性配对码。设备将在本地生成<strong>不可导出的 ECDSA P-256 私钥</strong>（仅公钥注册到服务端），后续自动通过一次性随机挑战签名 + AES-256-GCM 端到端加密访问，服务端与中转站均无法读取登录凭据或业务内容。</p>
<form id="pw-form" class="pw-form">
<div class="pw-row">
<input id="pw-input" type="password" autocomplete="current-password" placeholder="输入连接密码（或粘贴一次性配对码）" autofocus />
<button type="submit" id="pw-btn">加密连接</button>
</div>
</form>
<div id="state">正在检查本机非对称设备密钥…</div>
<p class="compat">E2EE v3 已启用（ECDSA P-256 不可导出私钥 + 一次性 Nonce 挑战签名 + ECDH + AES-256-GCM）。</p>`
      : `<h1>需要端到端加密设备配对</h1>
<p>当前尚未设置远程连接密码，请先在 DSH 远程模块中创建密码、使用一次性配对码 <code>?pair=&lt;code&gt;</code>，或使用完整加密链接打开：<code>https://…/#k=&lt;key&gt;</code></p>
<div id="state">正在检查本机非对称设备密钥…</div>`
    const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DSH 远程网关 · 密码验证</title>
<style>
:root{color-scheme:dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;box-sizing:border-box;background:#111114;color:#e7e7ea;
font:15px/1.6 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
.card{width:100%;max-width:440px;padding:28px;border:1px solid #2a2a31;border-radius:16px;background:#17171c;box-sizing:border-box}
h1{margin:0 0 10px;font-size:18px;letter-spacing:.2px}
p{margin:0 0 14px;color:#9b9ba4;font-size:13.5px}
code{background:#22222a;padding:2px 6px;border-radius:6px;color:#cfcfe6;font-size:12px}
.pw-form{margin-top:8px}
.pw-row{display:flex;gap:8px}
.pw-row input{flex:1;min-width:0;padding:10px 12px;border:1px solid #32323d;border-radius:8px;background:#111116;color:#e7e7ea;font-size:14px}
.pw-row button{padding:10px 18px;border:0;border-radius:8px;background:#4c7cff;color:#fff;font-size:14px;font-weight:500;cursor:pointer;white-space:nowrap}
.pw-row button:disabled{opacity:.6;cursor:default}
#state{margin-top:14px;font-size:13px;color:#8fb7ff;min-height:20px}
.fail{color:#ff9a9a !important}
.compat{margin:16px 0 0;padding-top:12px;border-top:1px solid #24242c;font-size:11.5px;color:#6f6f7a}
</style></head>
<body><div class="card">
${bodyContent}
</div>
<script src="/__dsh/shim.js" data-dsh-remote="unlock"></script>
</body></html>`
    // 解锁页是「登录表单」而不是鉴权失败：返回 200，否则微信/QQ 内置浏览器与部分 WebView
    // 会把 401 直接渲染成错误页，手机扫码看到的就是「打不开」而不是密码输入框。
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-frame-options': 'DENY',
    })
    res.end(html)
  }

  function sendJson(res, status, payload, extraHeaders = {}) {
    const body = Buffer.from(`${JSON.stringify(payload)}\n`)
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': body.length,
      'cache-control': 'no-store',
      ...extraHeaders,
    })
    res.end(body)
  }

  function deny(res, status, code, detail = null) {
    sendJson(res, status, detail ? { error: code, detail } : { error: code })
  }

  async function readBody(req, limit) {
    return new Promise((resolve, reject) => {
      const chunks = []
      let size = 0
      req.on('data', (chunk) => {
        size += chunk.length
        if (size > limit) {
          reject(new Error(`请求体超过上限 ${limit}`))
          req.destroy()
          return
        }
        chunks.push(chunk)
      })
      req.on('end', () => resolve(Buffer.concat(chunks)))
      req.on('error', reject)
    })
  }

  async function readJsonBody(req, limit) {
    try {
      const raw = await readBody(req, limit)
      return JSON.parse(raw.toString('utf8'))
    } catch {
      return null
    }
  }

  async function handleLegacyToken(req, res, url) {
    const token = url.searchParams.get('token')
    keys.reload()
    const viaApp = config.proxy.appBridge && keys.verifyAppToken(token)
    const viaLegacy = config.proxy.legacyToken && keys.verifyLegacyToken(token)
    if (!viaApp && !viaLegacy) {
      stats.rejected += 1
      // 加密链接是 PSK 不是 token：给出可操作的原因，避免客户端只看到 401
      const looksEncrypted = keys.findPskByValue(token)
      return deny(res, 401, looksEncrypted ? 'e2e_link_requires_browser' : 'bad_token')
    }
    const sid = b64u(newSessionId())
    plainSessions.set(sid, {
      sid,
      createdAt: Date.now(),
      expiresAt: Date.now() + sessions_ttl,
      channel: viaApp ? 'app' : 'legacy',
      token: viaApp ? token : null,
      sockets: new Set(),
    })
    res.setHeader('set-cookie', [
      `${PLAIN_COOKIE}=${sid}; ${cookieAttributes(req, Math.floor(sessions_ttl / 1000))}`,
      // 清除可能残留的旧 E2E 会话 cookie，避免浏览器切到明文 ?token= 通道后仍被注入 shim.js
      `${SESSION_COOKIE}=; ${cookieAttributes(req, 0)}`,
    ])
    res.writeHead(303, { location: './', 'cache-control': 'no-store' })
    res.end()
    if (viaApp) logger.info('app bridge session', { sid: sid.slice(0, 8), remote: clientAddr(req) })
  }

  /**
   * 自托管连接入口（方案 A）。
   * 手机扫码深链 → 自动填隧道地址 + 连接密码 → 请求 /__dsh/connect?password=...
   * relay 校验密码后，强制 Upstream 用「当前实时 launch token」换取会话 cookie，
   * 再下发 relay 会话 cookie。launch token 全程只在服务端内存里，网关重启后自动换新，手机无感。
   */
  async function handleConnect(req, res, url) {
    if (!password.enabled()) {
      stats.rejected += 1
      return sendJson(res, 503, { error: 'connect_password_not_set', hint: '在远程模块设置连接密码后再连接' })
    }
    const cooldown = checkPasswordCooldown(req)
    if (cooldown) {
      stats.rejected += 1
      return sendJson(
        res,
        429,
        {
          error: 'password_cooldown',
          retryAfterSec: cooldown.retryAfterSec,
          failures: cooldown.failures,
          hint: `密码错误次数过多，请等待 ${cooldown.retryAfterSec} 秒后再试`,
        },
        { 'retry-after': String(cooldown.retryAfterSec) },
      )
    }
    let submitted = url.searchParams.get('password')
    if (req.method === 'POST') {
      const body = await readJsonBody(req, 16 * 1024)
      submitted = body?.password ?? submitted
    }
    if (!password.verify(submitted)) {
      stats.rejected += 1
      logger.warn('connect password rejected', { remote: clientAddr(req) })
      const failInfo = recordPasswordFailure(req)
      return sendJson(
        res,
        401,
        {
          error: 'bad_connect_password',
          failures: failInfo.failures,
          ...(failInfo.cooldownSec > 0
            ? {
              cooldownSec: failInfo.cooldownSec,
              retryAfterSec: failInfo.cooldownSec,
              hint: `密码错误，已连续失败 ${failInfo.failures} 次，请冷却 ${failInfo.cooldownSec} 秒后重试`,
            }
            : { remaining: Math.max(0, passwordMaxFailures - failInfo.failures) }),
        },
        failInfo.cooldownSec > 0 ? { 'retry-after': String(failInfo.cooldownSec) } : {},
      )
    }
    clearPasswordFailures(req)
    // 关键：强制用当前实时 launch token 重新 bootstrap，兼容网关重启后 token 已变的情况
    try {
      await upstream.ensure({ force: true })
    } catch (error) {
      logger.warn('connect upstream bootstrap failed', { error: String(error?.message ?? error) })
      return sendJson(res, 502, { error: 'upstream_unavailable', detail: String(error?.message ?? error) })
    }
    if (!upstream.ready) {
      return sendJson(res, 502, { error: 'upstream_unavailable' })
    }
    const sid = b64u(newSessionId())
    plainSessions.set(sid, {
      sid,
      createdAt: Date.now(),
      expiresAt: Date.now() + sessions_ttl,
      channel: 'connect',
      token: null,
      sockets: new Set(),
    })
    res.setHeader('set-cookie', [
      `${PLAIN_COOKIE}=${sid}; ${cookieAttributes(req, Math.floor(sessions_ttl / 1000))}`,
      `${SESSION_COOKIE}=; ${cookieAttributes(req, 0)}`,
    ])
    logger.info('self-hosted connect session', { sid: sid.slice(0, 8), remote: clientAddr(req), upstreamPort: upstream.info.port })
    // JSON 模式给调试/客户端 SDK；浏览器扫码走 redirect 落到 SPA
    if (url.searchParams.get('format') === 'json') {
      return sendJson(res, 200, { ok: true, publicUrl: config.proxy?.publicUrl ?? null })
    }
    res.writeHead(303, { location: './', 'cache-control': 'no-store' })
    res.end()
  }

  return {
    server,
    stats,
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(config.listen.port, config.listen.host, () => {
          server.removeListener('error', reject)
          resolve(server.address())
        })
      })
    },
    /** 主动向在线会话推送新 PSK（WS 控制帧）。 */
    pushRenewal(session, payload) {
      if (!session?.channels?.size || session.authMode !== 'psk') return false
      let pushed = 0
      for (const { client } of session.channels.values()) {
        if (!client || client.closed) continue
        const frame = sealFrame({
          key: session.keys.s2c,
          sid: session.sid,
          seq: sessions.nextSeq(session),
          type: FRAME_CONTROL,
          plaintext: Buffer.from(JSON.stringify({ t: 'rotate', renew: payload })),
          aadExtra: sessionAad(session, 's2c'),
        })
        if (client.sendBinary(encodeLengthPrefixed(frame))) pushed += 1
      }
      if (pushed > 0) {
        logger.info?.('e2e psk renewal pushed', { sid: session.sidB64.slice(0, 8), channels: pushed })
      }
      return pushed > 0
    },
    /** 吊销明文/App 直连会话并断开其活跃 WS（令牌轮换或开启严格模式后旧设备必须升级/重连）。 */
    revokePlainSessions(channel = null, { keepToken = null } = {}) {
      let revoked = 0
      for (const [sid, entry] of plainSessions.entries()) {
        if (channel && entry.channel !== channel) continue
        if (keepToken && entry.token && entry.token === keepToken) continue
        plainSessions.delete(sid)
        revoked += 1
        if (entry.sockets) {
          for (const closeSocket of [...entry.sockets]) {
            try {
              closeSocket(4001, 'token rotated')
            } catch {}
          }
        }
      }
      return revoked
    },
    /** 吊销 E2E 加密会话（例如修改连接密码或重置隧道身份时立即生效）。 */
    revokeE2eSessions(options = {}) {
      return sessions.revoke(options)
    },
    /** 吊销指定非对称设备公钥并断开其所有活跃 E2EE v3 会话。 */
    revokeCredential(credId) {
      const removed = credStore.revoke(credId)
      const revokedSessions = sessions.revoke({ pskKid: credId, reason: 'credential revoked' })
      return { removed, revokedSessions }
    },
    credentials: credStore,
    close() {
      if (shouldCloseAgentBridge) {
        try { resolvedAgentBridge?.close?.() } catch {}
      }
      return new Promise((resolve) => {
        try { server.closeIdleConnections?.() } catch {}
        try { server.closeAllConnections?.() } catch {}
        server.close(() => resolve())
      })
    },
    describe() {
      return {
        listen: server.address(),
        ...stats,
        sessions: sessions.size,
        plainSessions: plainSessions.size,
        e2e: config.e2e.enabled,
        e2eStrict: isStrictE2e(),
        tunnelId: keys.tunnelId,
      }
    },
  }
}

/** Cloudflare/代理可能给出 `//path` 形式，统一成绝对路径。 */
function normalizePath(raw) {
  const value = typeof raw === 'string' && raw.length > 0 ? raw : '/'
  if (!value.startsWith('//')) return value
  return `/${value.slice(2)}`
}

/** /gw/* 只放行画面相关路径：网关的 admin 接口（brake/stop/takeover…）绝不对外暴露。 */
function gatewayPathAllowed(pathname, method = 'GET') {
  if (pathname === '/healthz') return true
  if (/^\/ws\/screens\/[\w.-]+\/stream$/.test(pathname)) return true
  if (/^\/api\/screens\/[\w.-]+\/(stream|preview)$/.test(pathname)) return true
  if (/^\/viewer\/[\w.-]+$/.test(pathname)) return method === 'GET'
  if (/^\/api\/screens\/[\w.-]+$/.test(pathname)) return method === 'GET'
  return false
}

/** 把 /gw/* 改写成网关自身的路径（去掉前缀），保留 query（token 在里面）。 */
function rewriteGatewayUrl(url) {
  const rest = `${url.pathname.slice(GATEWAY_PREFIX.length)}${url.search}`
  return new URL(rest.startsWith('/') ? rest : `/${rest}`, 'http://gateway.invalid')
}

function parseCookies(header) {
  const out = {}
  if (typeof header !== 'string' || header === '') return out
  for (const segment of header.split(';')) {
    const at = segment.indexOf('=')
    if (at === -1) continue
    const name = segment.slice(0, at).trim()
    const value = segment.slice(at + 1).trim()
    if (name) out[name] = value
  }
  return out
}
