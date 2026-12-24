/**
 * 宿主机（电脑端）局域网 E2EE 直连服务与端点上报器（零外部依赖）。
 *
 * 安全边界（与 quayremote gateway-agent 严格一致）：
 *   1. Default-Deny 白名单：仅放行 `/__dsh/health`、`/__dsh/handshake`、`/__dsh/pair`、
 *      `/__dsh/challenge`、`/__dsh/bind`、`/__dsh/v3/*`、`/__dsh/e2e` 与 WS `/__dsh/ws`；
 *      所有明文业务路径（`/api/*`、`/botmode/api/*`、`/gw/*`）及含敏感查询参数的请求一律 403；
 *   2. 仅采集 RFC1918 IPv4 与 ULA IPv6 私网地址，排除回环、链路本地与容器/虚拟网桥；
 *   3. 仅通过带 `X-Agent-Host-Id` + `X-Agent-Secret` 的认证通道上报 `POST /api/account/host/link`，
 *      日志中绝不打印密钥。
 */
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'

const EXCLUDED_IFACE_RE = /^(lo|docker|veth|br-|virbr|cni|flannel|kube|utun|tun|tap|wg|zt)/i
const FORBIDDEN_QUERY_KEYS = new Set(['token', 'password', 'secret', 'auth'])
const LAN_LINK_REFRESH_MS = 5 * 60 * 1000
const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

function stripHopByHopHeaders(headers = {}) {
  const out = {}
  const connTokens = String(headers.connection || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (HOP_BY_HOP_HEADERS.has(lower) || connTokens.includes(lower)) continue
    out[k] = v
  }
  return out
}

const ALLOWED_HTTP_PATHS = new Map([
  ['/__dsh/health', new Set(['GET', 'HEAD', 'OPTIONS'])],
  ['/__dsh/handshake', new Set(['GET', 'HEAD', 'POST', 'OPTIONS'])],
  ['/__dsh/pair', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/challenge', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/bind', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/pair', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/challenge', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/v3/bind', new Set(['POST', 'OPTIONS'])],
  ['/__dsh/e2e', new Set(['POST', 'OPTIONS'])],
])

export function isPrivateLanIp(raw) {
  const ip = String(raw || '').trim().toLowerCase()
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (m) {
    const nums = m.slice(1).map(Number)
    if (nums.some((n) => n < 0 || n > 255)) return false
    const [a, b] = nums
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  }
  return ip.includes(':') && (ip.startsWith('fc') || ip.startsWith('fd')) && /^[0-9a-f:]+$/.test(ip)
}

function parseSafeUrl(rawPath) {
  const raw = String(rawPath || '/')
  if (raw.includes('\0') || /(^|\/)\.\.(\/|$)/.test(raw)) return null
  let parsed
  try {
    parsed = new URL(raw, 'http://lan.invalid')
  } catch {
    return null
  }
  for (const key of parsed.searchParams.keys()) {
    if (FORBIDDEN_QUERY_KEYS.has(key.toLowerCase())) return null
  }
  return parsed
}

export function isAllowedLanHttpPath(rawPath, method = 'GET') {
  const parsed = parseSafeUrl(rawPath)
  if (!parsed) return false
  const methods = ALLOWED_HTTP_PATHS.get(parsed.pathname)
  if (!methods) return false
  return methods.has(String(method || 'GET').toUpperCase())
}

export function isAllowedLanWsPath(rawPath) {
  const parsed = parseSafeUrl(rawPath)
  if (!parsed) return false
  return parsed.pathname === '/__dsh/ws'
}

export function collectLanEndpoints(port, { proto = 'http', interfaces = os.networkInterfaces(), max = 8 } = {}) {
  const cleanPort = Number(port)
  if (!Number.isInteger(cleanPort) || cleanPort < 1 || cleanPort > 65535) return []
  const seen = new Set()
  const out = []
  for (const [iface, addrs] of Object.entries(interfaces || {})) {
    if (EXCLUDED_IFACE_RE.test(iface)) continue
    for (const info of addrs || []) {
      if (!info || info.internal) continue
      const ip = String(info.address || '').split('%')[0].trim()
      if (!isPrivateLanIp(ip)) continue
      const key = `${ip}:${cleanPort}`
      if (seen.has(key)) continue
      seen.add(key)
      out.push({
        ip,
        port: cleanPort,
        proto: proto === 'https' ? 'https' : 'http',
        family: ip.includes(':') ? 6 : 4,
        cidr: String(info.cidr || '').slice(0, 48),
        iface: String(iface).slice(0, 32),
      })
      if (out.length >= max) return out
    }
  }
  return out
}

function sendJson(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
  })
  res.end(body)
}

function proxyHealth(req, res, { localHost, localPort, hostId }) {
  const upstream = http.request({
    hostname: localHost,
    port: localPort,
    path: '/__dsh/health',
    method: 'GET',
    timeout: 2_000,
    headers: { 'cache-control': 'no-store', 'x-dsh-via-lan': '1' },
  }, (upRes) => {
    const chunks = []
    upRes.on('data', (c) => chunks.push(c))
    upRes.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      let data
      try { data = JSON.parse(raw) } catch { return sendJson(res, 502, { ok: false, error: 'invalid_health_json' }) }
      if (hostId && !data.hostId) data.hostId = hostId
      data.viaLan = true
      sendJson(res, upRes.statusCode || 200, data)
    })
  })
  upstream.on('timeout', () => upstream.destroy(new Error('health timeout')))
  upstream.on('error', () => sendJson(res, 502, { ok: false, error: 'local_relay_unavailable' }))
  upstream.end()
}

export function startLanDirectServer({
  localHost = '127.0.0.1',
  localPort = 44691,
  listenHost = '0.0.0.0',
  listenPort = 0,
  hostId = '',
  logger = console,
} = {}) {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 64, keepAliveMsecs: 30_000 })
  const server = http.createServer((req, res) => {
    const method = String(req.method || 'GET').toUpperCase()
    if (!isAllowedLanHttpPath(req.url || '/', method)) {
      sendJson(res, 403, { ok: false, error: 'lan_e2e_strict_required' })
      return
    }
    const parsed = parseSafeUrl(req.url || '/')
    if (parsed.pathname === '/__dsh/health' && method === 'GET') {
      proxyHealth(req, res, { localHost, localPort, hostId })
      return
    }
    const fwdHeaders = stripHopByHopHeaders(req.headers)
    fwdHeaders['x-dsh-via-lan'] = '1'
    delete fwdHeaders['x-agent-secret']
    const upstream = http.request({
      hostname: localHost,
      port: localPort,
      path: req.url,
      method,
      headers: fwdHeaders,
      agent,
    }, (upRes) => {
      const respHeaders = stripHopByHopHeaders(upRes.headers)
      res.writeHead(upRes.statusCode || 502, respHeaders)
      upRes.pipe(res)
    })
    upstream.on('error', () => {
      if (!res.headersSent) sendJson(res, 502, { ok: false, error: 'local_relay_unavailable' })
      else res.destroy()
    })
    req.on('error', () => {
      try { upstream.destroy() } catch {}
    })
    res.on('close', () => {
      if (!res.writableEnded) {
        try { upstream.destroy() } catch {}
      }
    })
    req.pipe(upstream)
  })

  server.on('upgrade', (req, clientSocket, head) => {
    if (!isAllowedLanWsPath(req.url || '/')) {
      clientSocket.end('HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{"error":"lan_e2e_strict_required"}')
      return
    }
    clientSocket.setNoDelay?.(true)
    clientSocket.setKeepAlive?.(true, 10_000)
    let clientGone = false
    const upSocket = net.connect(localPort, localHost)
    const connectTimer = setTimeout(() => {
      if (upSocket.connecting) teardown()
    }, 5_000)
    connectTimer.unref?.()
    const teardown = () => {
      clearTimeout(connectTimer)
      try { upSocket.destroy() } catch {}
      try { clientSocket.destroy() } catch {}
    }
    upSocket.on('connect', () => {
      clearTimeout(connectTimer)
      if (clientGone || clientSocket.destroyed) {
        try { upSocket.destroy() } catch {}
        return
      }
      upSocket.setNoDelay?.(true)
      upSocket.setKeepAlive?.(true, 10_000)
      const lines = [`${req.method || 'GET'} ${req.url} HTTP/${req.httpVersion || '1.1'}`]
      for (const [k, v] of Object.entries(req.headers || {})) {
        if (k.toLowerCase() === 'x-agent-secret') continue
        if (Array.isArray(v)) {
          for (const item of v) lines.push(`${k}: ${item}`)
        } else if (v !== undefined) {
          lines.push(`${k}: ${v}`)
        }
      }
      lines.push('X-DSH-Via-Lan: 1', '', '')
      upSocket.write(lines.join('\r\n'))
      if (head && head.length > 0) upSocket.write(head)
      upSocket.pipe(clientSocket)
      clientSocket.pipe(upSocket)
    })
    upSocket.on('error', teardown)
    clientSocket.on('error', teardown)
    upSocket.on('close', () => {
      clearTimeout(connectTimer)
      if (!clientSocket.destroyed) {
        try { clientSocket.end() } catch {}
        setTimeout(() => { try { if (!clientSocket.destroyed) clientSocket.destroy() } catch {} }, 1_000).unref?.()
      }
    })
    clientSocket.on('close', () => {
      clientGone = true
      clearTimeout(connectTimer)
      if (!upSocket.destroyed) {
        try { upSocket.end() } catch {}
        setTimeout(() => { try { if (!upSocket.destroyed) upSocket.destroy() } catch {} }, 1_000).unref?.()
      }
    })
  })

  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(listenPort, listenHost, () => {
      server.removeListener('error', reject)
      const addr = server.address()
      const boundPort = typeof addr === 'object' && addr ? addr.port : listenPort
      logger.log?.(`[agent:lan] listening on ${listenHost}:${boundPort} -> ${localHost}:${localPort} (strict E2EE whitelist)`)
      resolve({
        port: boundPort,
        server,
        close() {
          try { agent.destroy() } catch {}
          return new Promise((done) => server.close(() => done()))
        },
      })
    })
  })
}

async function fetchLocalHealth(localHost, localPort) {
  return new Promise((resolve) => {
    const req = http.get({
      hostname: localHost,
      port: localPort,
      path: '/__dsh/health',
      timeout: 2_000,
    }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))
        } catch {
          resolve({})
        }
      })
    })
    req.on('timeout', () => req.destroy())
    req.on('error', () => resolve({}))
  })
}

export async function reportHostLink({
  gatewayUrl,
  getGatewayUrl = null,
  hostId,
  secret,
  lanPort,
  localHost = '127.0.0.1',
  localPort = 44691,
  fetchImpl = globalThis.fetch,
  interfaces,
  logger = console,
} = {}) {
  const effectiveGatewayUrl = String((typeof getGatewayUrl === 'function' ? getGatewayUrl() : gatewayUrl) || gatewayUrl || '').trim()
  if (!effectiveGatewayUrl || !hostId || !secret || !fetchImpl) return { ok: false, skipped: true }
  const health = await fetchLocalHealth(localHost, localPort)
  const lanEndpoints = collectLanEndpoints(lanPort, interfaces ? { interfaces } : {})
  const body = {
    state: 'connected',
    e2e: {
      kid: health.pskKid || '',
      fingerprint: health.fingerprint || '',
      protoVer: Number(health.protoMax || 3),
    },
    lanEndpoints,
    lanUpdatedAt: Date.now(),
  }
  const url = `${effectiveGatewayUrl.replace(/\/+$/, '')}/api/account/host/link`
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-agent-host-id': hostId,
        'x-agent-secret': secret,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout?.(5_000),
    })
    if (!res.ok) {
      logger.warn?.(`[agent:lan] host/link rejected status=${res.status}`)
      return { ok: false, status: res.status }
    }
    return { ok: true, status: res.status, count: lanEndpoints.length }
  } catch (err) {
    logger.warn?.(`[agent:lan] host/link report failed: ${String(err?.message || err)}`)
    return { ok: false, error: String(err?.message || err) }
  }
}

export function startLanDirectReporter(opts = {}) {
  let stopped = false
  let timer = null
  const intervalMs = Number(opts.intervalMs || LAN_LINK_REFRESH_MS)
  const tick = () => {
    if (stopped) return
    void reportHostLink(opts)
  }
  tick()
  timer = setInterval(tick, intervalMs)
  timer.unref?.()
  return {
    refresh: tick,
    stop() {
      stopped = true
      if (timer) { clearInterval(timer); timer = null }
    },
  }
}
