/**
 * 多域名容灾路由与四级传输路径选路器：
 *   LAN → P2P (WebRTC) → TURN → Relay
 *
 * 内置主中继域名与 8 个备用域名，支持：
 *   - GET /api/v1/routing/hosts/{id} 动态网关发现（5 分钟缓存，1013/失败立即失效重查）；
 *   - 多域名 /healthz 并发竞速探测与自动故障转移；
 *   - 严格校验 HTTP 白名单（httpServerAllowlist），兼容代理 env。
 */
import { fetchWithProxy, isHttpOriginAllowed } from './net-policy.mjs'

export const PRIMARY_RELAY_URL = 'https://quaybot.cc.cd'

export const BACKUP_RELAY_URLS = Object.freeze([
  'https://quay.us.ci',
  'https://quay.bot.cd',
  'https://quay.new.tg',
  'https://quay.ccwu.cc',
  'https://quay.kz.ci',
  'https://quay.xyz.ci',
  'https://quay.pc.ci',
  'https://quay.nl0.net',
])

export const ALL_RELAY_URLS = Object.freeze([PRIMARY_RELAY_URL, ...BACKUP_RELAY_URLS])

export const TRANSPORT_TIERS = Object.freeze(['lan', 'p2p', 'turn', 'relay'])

const ROUTING_CACHE_TTL_MS = 5 * 60 * 1000
const routingCache = new Map()
const BUILT_IN_RELAY_SET = new Set(ALL_RELAY_URLS.map((u) => cleanBaseUrl(u).toLowerCase()))

export const DEFAULT_CIRCUIT_FAILURE_THRESHOLD = 2
export const DEFAULT_CIRCUIT_BASE_COOLDOWN_MS = 60_000
export const DEFAULT_CIRCUIT_MAX_COOLDOWN_MS = 5 * 60_000

function cleanBaseUrl(raw) {
  return String(raw || '').trim().replace(/\/+$/u, '')
}

export function isBuiltInRelayUrl(rawUrl) {
  const cleaned = cleanBaseUrl(rawUrl).toLowerCase()
  return Boolean(cleaned && BUILT_IN_RELAY_SET.has(cleaned))
}

/**
 * 构造某个配置域名对应的候选域名列表：
 * - 若首选属于内置官方 9 域名之一（或为空），自动展开其余 8 个官方备用域名用于容灾切换；
 * - 若首选为自定义私有域名，默认只保留该私有域名（除非显式传入 extraCandidates），防止凭据误发至官方域名。
 */
export function buildRelayCandidateList(preferredUrl = PRIMARY_RELAY_URL, extraCandidates = []) {
  const preferred = cleanBaseUrl(preferredUrl || PRIMARY_RELAY_URL)
  const extras = Array.isArray(extraCandidates) ? extraCandidates.map(cleanBaseUrl).filter(Boolean) : []
  const pool = isBuiltInRelayUrl(preferred)
    ? [preferred, ...extras, ...ALL_RELAY_URLS]
    : [preferred, ...extras]
  return [...new Set(pool.filter(Boolean))]
}

/** 判断 HTTP 响应状态码是否属于中继节点/边缘网关故障（应熔断并切换域名）。 */
export function shouldFailoverStatus(status) {
  const code = Number(status || 0)
  return code === 429 || code === 500 || code === 502 || code === 503 || code === 504
    || (code >= 520 && code <= 526)
}

/**
 * 判断错误是否为典型的 DNS/超时/连接拒绝等域级故障（可立即触发熔断切换备用域）。
 */
export function isImmediateTripError(error) {
  const msg = String(error?.cause?.code || error?.code || error?.message || error || '')
  return /\b(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ETIMEDOUT|ECONNRESET|ERR_TLS|CERT_|SSL_|TimeoutError|AbortError)\b|timed?\s*out|timeout|aborted|Could not resolve/iu.test(msg)
}

/**
 * 中继多域名熔断器：
 * - 连续失败达到阈值（或命中 DNS/超时/连接拒绝）即进入冷却熔断窗口；
 * - 冷却窗口随连续熔断指数退避（60s -> 120s -> 240s -> 上限 300s）；
 * - 任意成功立即清零并记住最近健康域名；
 * - 全部候选都处于熔断期时，按冷却到期最早的顺序允许半开探测，避免彻底死锁。
 */
export function createRelayCircuitBreaker({
  failureThreshold = DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
  baseCooldownMs = DEFAULT_CIRCUIT_BASE_COOLDOWN_MS,
  maxCooldownMs = DEFAULT_CIRCUIT_MAX_COOLDOWN_MS,
  now = () => Date.now(),
} = {}) {
  const states = new Map()
  let lastHealthyUrl = null

  const getOrCreate = (rawUrl) => {
    const key = cleanBaseUrl(rawUrl)
    let st = states.get(key)
    if (!st) {
      st = {
        failures: 0,
        openUntil: 0,
        cooldownMs: 0,
        lastFailureAt: 0,
        lastSuccessAt: 0,
        lastError: null,
        totalFailures: 0,
        totalSuccesses: 0,
      }
      states.set(key, st)
    }
    return { key, st }
  }

  const recordSuccess = (rawUrl) => {
    const { key, st } = getOrCreate(rawUrl)
    if (!key) return
    st.failures = 0
    st.openUntil = 0
    st.cooldownMs = 0
    st.lastSuccessAt = now()
    st.lastError = null
    st.totalSuccesses += 1
    lastHealthyUrl = key
  }

  const recordFailure = (rawUrl, error = null, { immediateOpen = false } = {}) => {
    const { key, st } = getOrCreate(rawUrl)
    if (!key) return { opened: false, openUntil: 0, failures: 0 }
    const ts = now()
    st.failures += 1
    st.totalFailures += 1
    st.lastFailureAt = ts
    st.lastError = error ? String(error?.message ?? error).slice(0, 200) : st.lastError
    let opened = false
    if (st.openUntil > ts) {
      // 已经处于熔断期（如多泳道并发失败），不重复翻倍冷却时间，只刷新错误摘要
      return { opened: false, openUntil: st.openUntil, failures: st.failures }
    }
    if (immediateOpen || st.failures >= failureThreshold) {
      st.cooldownMs = st.cooldownMs > 0
        ? Math.min(st.cooldownMs * 2, maxCooldownMs)
        : baseCooldownMs
      st.openUntil = ts + st.cooldownMs
      opened = true
      if (lastHealthyUrl === key) lastHealthyUrl = null
    }
    return { opened, openUntil: st.openUntil, failures: st.failures }
  }

  const isOpen = (rawUrl) => {
    const key = cleanBaseUrl(rawUrl)
    const st = states.get(key)
    return Boolean(st && st.openUntil > now())
  }

  const orderCandidates = (candidates, { preferLastHealthy = true } = {}) => {
    const unique = [...new Set((candidates || []).map(cleanBaseUrl).filter(Boolean))]
    const ts = now()
    const closed = []
    const open = []
    for (const url of unique) {
      const st = states.get(url)
      if (st && st.openUntil > ts) {
        open.push({ url, openUntil: st.openUntil })
      } else {
        closed.push(url)
      }
    }
    if (preferLastHealthy && lastHealthyUrl) {
      const idx = closed.indexOf(lastHealthyUrl)
      if (idx > 0) {
        closed.splice(idx, 1)
        closed.unshift(lastHealthyUrl)
      }
    }
    open.sort((a, b) => a.openUntil - b.openUntil)
    return [...closed, ...open.map((x) => x.url)]
  }

  const snapshot = (candidates = null) => {
    const ts = now()
    const keys = Array.isArray(candidates) && candidates.length > 0
      ? [...new Set(candidates.map(cleanBaseUrl).filter(Boolean))]
      : [...states.keys()]
    const domains = {}
    for (const key of keys) {
      const st = states.get(key)
      if (!st) {
        domains[key] = { state: 'closed', failures: 0, retryAfterMs: 0, lastError: null }
      } else {
        const retryAfterMs = Math.max(0, st.openUntil - ts)
        domains[key] = {
          state: retryAfterMs > 0 ? 'open' : (st.failures > 0 ? 'half_open' : 'closed'),
          failures: st.failures,
          retryAfterMs,
          lastError: st.lastError,
        }
      }
    }
    return { lastHealthyUrl, domains }
  }

  const reset = () => {
    states.clear()
    lastHealthyUrl = null
  }

  return {
    recordSuccess,
    recordFailure,
    isOpen,
    orderCandidates,
    snapshot,
    reset,
    getLastHealthyUrl: () => lastHealthyUrl,
  }
}

export const defaultRelayCircuitBreaker = createRelayCircuitBreaker()

/**
 * 带超时熔断与自动切域名的中继 HTTP 请求器。
 * - 网络错误/超时/DNS 失败立即记录熔断并切换下一候选域；
 * - HTTP 429/500/502/503/504/52x 视为节点故障，记录失败并切域重试；
 * - 其余 2xx/3xx/4xx 立即返回并标记该域名健康（避免把鉴权/参数错误误判为域名宕机）。
 */
export async function fetchRelayWithFailover({
  candidates = null,
  preferred = PRIMARY_RELAY_URL,
  path = '/',
  init = {},
  timeoutMs = 5_000,
  env = process.env,
  allowlist = undefined,
  circuit = defaultRelayCircuitBreaker,
  fetchImpl = fetchWithProxy,
} = {}) {
  const initialList = Array.isArray(candidates) && candidates.length > 0
    ? [...new Set(candidates.map(cleanBaseUrl).filter(Boolean))]
    : buildRelayCandidateList(preferred)
  const allowed = initialList.filter((u) => {
    try {
      return isHttpOriginAllowed(u, allowlist, env)
    } catch {
      return false
    }
  })
  if (allowed.length === 0) {
    throw new Error('无可用的中继候选地址')
  }
  const primary = cleanBaseUrl(preferred || allowed[0])
  const ordered = circuit ? circuit.orderCandidates(allowed) : allowed
  const normalizedPath = String(path || '/').startsWith('/') ? String(path || '/') : `/${path}`

  let lastError = null
  let lastRes = null
  let lastBase = ordered[0]
  let attempts = 0
  const errors = []

  for (let i = 0; i < ordered.length; i += 1) {
    const base = ordered[i]
    const targetUrl = `${base}${normalizedPath}`
    attempts += 1
    lastBase = base
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(new Error(`timeout after ${timeoutMs}ms`)), timeoutMs)
    const onOuterAbort = () => controller.abort(init.signal?.reason)
    if (init.signal) {
      if (init.signal.aborted) {
        clearTimeout(timer)
        throw init.signal.reason || new Error('aborted')
      }
      init.signal.addEventListener('abort', onOuterAbort, { once: true })
    }
    try {
      const res = await fetchImpl(targetUrl, {
        ...init,
        signal: controller.signal,
      }, { env, timeoutMs })
      if (shouldFailoverStatus(res.status) && i < ordered.length - 1) {
        circuit?.recordFailure(base, `HTTP ${res.status}`, { immediateOpen: res.status >= 502 })
        lastRes = res
        errors.push(`${base}: HTTP ${res.status}`)
        await res.text().catch(() => {})
        continue
      }
      if (shouldFailoverStatus(res.status)) {
        circuit?.recordFailure(base, `HTTP ${res.status}`, { immediateOpen: false })
        lastRes = res
        return {
          response: res,
          baseUrl: base,
          url: targetUrl,
          fallbackUsed: base !== primary,
          attempts,
        }
      }
      circuit?.recordSuccess(base)
      return {
        response: res,
        baseUrl: base,
        url: targetUrl,
        fallbackUsed: base !== primary,
        attempts,
      }
    } catch (error) {
      if (init.signal?.aborted) throw error
      const msg = String(error?.cause?.code || error?.code || error?.message || error)
      circuit?.recordFailure(base, msg, { immediateOpen: isImmediateTripError(error) })
      lastError = error
      errors.push(`${base}: ${msg}`)
    } finally {
      clearTimeout(timer)
      if (init.signal) init.signal.removeEventListener('abort', onOuterAbort)
    }
  }

  if (lastRes) {
    return {
      response: lastRes,
      baseUrl: lastBase,
      url: `${lastBase}${normalizedPath}`,
      fallbackUsed: lastBase !== primary,
      attempts,
    }
  }
  const summary = errors.slice(0, 3).join('; ') + (errors.length > 3 ? ` 等共 ${errors.length} 个域名` : '')
  const err = new Error(`所有 ${ordered.length} 个中继域名均不可达（${summary}）`)
  err.cause = lastError
  err.attempts = attempts
  throw err
}

export function invalidateRoutingCache(hostId = null) {
  if (!hostId) {
    routingCache.clear()
    return
  }
  const suffix = `::${String(hostId).trim().toLowerCase()}`
  for (const key of routingCache.keys()) {
    if (key.endsWith(suffix)) routingCache.delete(key)
  }
}

/**
 * 动态查询目标 Host 对应的最优中继网关：`GET /api/v1/routing/hosts/{hostId}`。
 * 成功结果缓存 5 分钟（命中不续期）；服务端返回 1013 或建连失败时调用 invalidateRoutingCache。
 */
export async function discoverHostGateway({
  serverUrl = PRIMARY_RELAY_URL,
  hostId,
  authHeader = '',
  allowlist = undefined,
  env = process.env,
  timeoutMs = 3_500,
} = {}) {
  const base = cleanBaseUrl(serverUrl)
  const id = String(hostId || '').trim()
  if (!id) throw new Error('hostId 不能为空')
  const cacheKey = `${base}::${id.toLowerCase()}`
  const cached = routingCache.get(cacheKey)
  if (cached && cached.expiresAt > Date.now()) {
    return { ...cached.value, cached: true }
  }
  const url = `${base}/api/v1/routing/hosts/${encodeURIComponent(id)}`
  if (!isHttpOriginAllowed(url, allowlist, env)) {
    throw new Error(`不允许的明文 HTTP 路由发现地址: ${base}`)
  }
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetchWithProxy(url, {
      method: 'GET',
      headers: {
        accept: 'application/json',
        ...(authHeader ? { authorization: authHeader } : {}),
      },
      signal: controller.signal,
    }, { env, timeoutMs })
    if (!res.ok) {
      throw new Error(`routing discovery HTTP ${res.status}`)
    }
    const data = await res.json()
    const apiUrl = cleanBaseUrl(data?.apiUrl || data?.gatewayUrl || base)
    const wsUrl = String(data?.wsUrl || '').trim() || `${apiUrl.replace(/^http/i, 'ws')}/ws/v1/connect`
    if (!isHttpOriginAllowed(apiUrl, allowlist, env) || !isHttpOriginAllowed(wsUrl, allowlist, env)) {
      throw new Error(`网关下发的跨站地址未通过安全策略校验: ${apiUrl}`)
    }
    const value = {
      ok: true,
      hostId: id,
      gatewayId: String(data?.gatewayId || 'self'),
      apiUrl,
      wsUrl,
      fallbacks: Array.isArray(data?.fallbacks)
        ? data.fallbacks.map(cleanBaseUrl).filter((u) => u && isHttpOriginAllowed(u, allowlist, env))
        : [],
      turnAvailable: Boolean(data?.turnAvailable),
      cached: false,
    }
    const ttlMs = Math.max(10_000, Math.min(ROUTING_CACHE_TTL_MS, Number(data?.ttlMs || ROUTING_CACHE_TTL_MS)))
    routingCache.set(cacheKey, { value, expiresAt: Date.now() + ttlMs })
    return value
  } finally {
    clearTimeout(timer)
  }
}

/**
 * 并发探测候选域名池 `/healthz`，返回最快可达的中继域名（优先 preferred）。
 */
export async function selectReachableRelay({
  candidates = ALL_RELAY_URLS,
  preferred = PRIMARY_RELAY_URL,
  allowlist = undefined,
  env = process.env,
  timeoutMs = 2_500,
} = {}) {
  const ordered = [...new Set([preferred, ...candidates].map(cleanBaseUrl).filter(Boolean))]
    .filter((u) => {
      try {
        return isHttpOriginAllowed(u, allowlist, env)
      } catch {
        return false
      }
    })
  if (ordered.length === 0) {
    throw new Error('无可用的中继候选地址')
  }

  const probeOne = async (baseUrl) => {
    const t0 = Date.now()
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const res = await fetchWithProxy(`${baseUrl}/healthz`, {
        method: 'GET',
        signal: controller.signal,
        headers: { accept: 'application/json,text/plain' },
      }, { env, timeoutMs })
      if (!res.ok) return null
      return { url: baseUrl, rttMs: Date.now() - t0 }
    } catch {
      return null
    } finally {
      clearTimeout(timer)
    }
  }

  // 先快速探测首选域名（不打扰其他备用域名）
  const firstHit = await probeOne(ordered[0])
  if (firstHit) return { ...firstHit, fallbackUsed: false, attempts: 1 }

  // 首选不可达时并发竞速探测其余候选
  const rest = ordered.slice(1)
  if (rest.length === 0) {
    throw new Error(`所有中继地址均不可达（已探测 ${ordered.join(', ')}）`)
  }
  const results = await Promise.all(rest.map(probeOne))
  const healthy = results.filter(Boolean).sort((a, b) => a.rttMs - b.rttMs)
  if (healthy.length === 0) {
    throw new Error(`所有 ${ordered.length} 个中继地址均不可达`)
  }
  return { ...healthy[0], fallbackUsed: true, attempts: ordered.length }
}

/**
 * 四级传输路径决策计划：LAN → P2P (WebRTC) → TURN → Relay。
 */
export function buildTransportPlan({
  lanAvailable = false,
  lanCandidates = [],
  webrtcEnabled = true,
  forceRelay = false,
  stunUrls = [],
  turnUrls = [],
  relayUrl = PRIMARY_RELAY_URL,
  relayFallbacks = BACKUP_RELAY_URLS,
} = {}) {
  const steps = []
  if (!forceRelay && lanAvailable && Array.isArray(lanCandidates) && lanCandidates.length > 0) {
    steps.push({ tier: 'lan', targets: lanCandidates.slice(), encrypted: true, priority: 1 })
  }
  if (!forceRelay && webrtcEnabled) {
    steps.push({
      tier: 'p2p',
      iceServers: stunUrls.length > 0 ? [{ urls: stunUrls }] : [],
      iceTransportPolicy: 'all',
      encrypted: true,
      priority: 2,
    })
    if (Array.isArray(turnUrls) && turnUrls.length > 0) {
      steps.push({
        tier: 'turn',
        iceServers: [{ urls: turnUrls }],
        iceTransportPolicy: 'relay',
        encrypted: true,
        priority: 3,
      })
    }
  }
  steps.push({
    tier: 'relay',
    primary: cleanBaseUrl(relayUrl),
    fallbacks: relayFallbacks.map(cleanBaseUrl).filter((u) => u && u !== cleanBaseUrl(relayUrl)),
    encrypted: true,
    priority: 4,
  })
  return { tiers: steps.map((s) => s.tier), steps }
}
