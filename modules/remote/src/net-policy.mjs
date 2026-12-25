/**
 * 统一网络策略模块（零外部依赖）：
 *   1. 代理环境变量解析：HTTPS_PROXY / HTTP_PROXY / ALL_PROXY（大小写兼容）+ NO_PROXY（后缀、CIDR、端口、通配符）；
 *   2. HTTP 明文来源白名单（httpServerAllowlist / DSH_REMOTE_HTTP_SERVER_ALLOWLIST）：
 *      仅允许 HTTPS、本机回环，或显式放行的 IPv4/IPv6 CIDR / 单 IP / 精确主机名（如 Tailscale 100.64.0.0/10）；
 *   3. 代理感知 fetchWithProxy：走代理时使用原生 HTTP CONNECT 隧道（HTTPS）或正向代理转发（HTTP），
 *      返回兼容 Web Response 最小接口的对象。
 */
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import tls from 'node:tls'

const DEFAULT_LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1'])

function ipv4ToInt(ip) {
  const parts = String(ip).split('.')
  if (parts.length !== 4) return null
  let out = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    out = (out * 256) + n
  }
  return out >>> 0
}

function expandIpv6(ip) {
  const clean = String(ip).trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0]
  if (!clean.includes(':')) return null
  const halves = clean.split('::')
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(':') : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : []
  // Handle embedded IPv4 suffix (e.g. ::ffff:192.0.2.1)
  if (right.length > 0 && right[right.length - 1].includes('.')) {
    const v4 = ipv4ToInt(right.pop())
    if (v4 === null) return null
    right.push(((v4 >>> 16) & 0xffff).toString(16))
    right.push((v4 & 0xffff).toString(16))
  }
  if (left.length > 0 && left[left.length - 1].includes('.')) {
    const v4 = ipv4ToInt(left.pop())
    if (v4 === null) return null
    left.push(((v4 >>> 16) & 0xffff).toString(16))
    left.push((v4 & 0xffff).toString(16))
  }
  const missing = 8 - (left.length + right.length)
  if (halves.length === 1 && missing !== 0) return null
  if (missing < 0) return null
  const groups = [...left, ...Array(missing).fill('0'), ...right]
  if (groups.length !== 8) return null
  let val = 0n
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null
    val = (val << 16n) | BigInt(parseInt(g, 16))
  }
  return val
}

function parseCidrRule(raw) {
  const idx = raw.lastIndexOf('/')
  if (idx <= 0) return null
  const ipPart = raw.slice(0, idx).trim().replace(/^\[|\]$/g, '')
  const bitsStr = raw.slice(idx + 1).trim()
  if (!/^\d{1,3}$/.test(bitsStr)) return null
  const bits = Number(bitsStr)
  const v4 = ipv4ToInt(ipPart)
  if (v4 !== null) {
    if (bits < 0 || bits > 32) throw new Error(`无效 IPv4 CIDR: ${raw}`)
    const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0)
    return { kind: 'v4cidr', network: (v4 & mask) >>> 0, mask }
  }
  const v6 = expandIpv6(ipPart)
  if (v6 !== null) {
    if (bits < 0 || bits > 128) throw new Error(`无效 IPv6 CIDR: ${raw}`)
    const shift = BigInt(128 - bits)
    const mask = bits === 0 ? 0n : (((1n << 128n) - 1n) ^ ((1n << shift) - 1n))
    return { kind: 'v6cidr', network: v6 & mask, mask }
  }
  throw new Error(`无效 CIDR 网段: ${raw}`)
}

function normalizeHostname(raw) {
  return String(raw || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '')
}

function isValidExactHostname(raw) {
  return /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/i.test(raw)
}

/**
 * 解析 HTTP 白名单规则列表（支持数组或逗号分隔字符串）。
 * 遇到无效网段或非法项时抛出异常（fail closed）。
 */
export function parseHttpAllowlist(input = undefined, env = process.env) {
  const source = input !== undefined
    ? input
    : (env?.DSH_REMOTE_HTTP_SERVER_ALLOWLIST ?? '')
  const items = Array.isArray(source)
    ? source
    : String(source || '').split(',')
  const rules = []
  for (const rawItem of items) {
    const item = String(rawItem || '').trim()
    if (!item) continue
    if (item.includes('://')) {
      throw new Error(`无效的 httpServerAllowlist 项（不要包含协议头）: ${item}`)
    }
    if (item.includes('/')) {
      rules.push(parseCidrRule(item))
      continue
    }
    const bare = normalizeHostname(item)
    const v4 = ipv4ToInt(bare)
    if (v4 !== null) {
      rules.push({ kind: 'v4cidr', network: v4, mask: 0xffffffff })
      continue
    }
    const v6 = expandIpv6(bare)
    if (v6 !== null) {
      rules.push({ kind: 'v6cidr', network: v6, mask: (1n << 128n) - 1n })
      continue
    }
    if (isValidExactHostname(bare)) {
      rules.push({ kind: 'host', host: bare })
      continue
    }
    throw new Error(`无效的 httpServerAllowlist 项: ${item}`)
  }
  return rules
}

function matchesRules(hostRaw, rules) {
  const host = normalizeHostname(hostRaw)
  if (!host) return false
  const v4 = ipv4ToInt(host)
  const v6 = v4 === null ? expandIpv6(host) : null
  for (const rule of rules) {
    if (rule.kind === 'v4cidr' && v4 !== null) {
      if (((v4 & rule.mask) >>> 0) === rule.network) return true
    } else if (rule.kind === 'v6cidr' && v6 !== null) {
      if ((v6 & rule.mask) === rule.network) return true
    } else if (rule.kind === 'host' && host === rule.host) {
      return true
    }
  }
  return false
}

/**
 * 校验中转 URL 是否允许：
 *   - https: / wss: 始终允许；
 *   - http: / ws: 默认仅放行 localhost / 127.0.0.1 / ::1；
 *   - 若提供 allowlist（如 Tailscale `100.64.0.0/10` 或内网 RFC1918），匹配后放行。
 */
export function isHttpOriginAllowed(targetUrl, allowlist = undefined, env = process.env) {
  const parsed = targetUrl instanceof URL ? targetUrl : new URL(String(targetUrl))
  const proto = parsed.protocol.toLowerCase()
  if (proto === 'https:' || proto === 'wss:') return true
  if (proto !== 'http:' && proto !== 'ws:') return false
  const host = normalizeHostname(parsed.hostname)
  if (DEFAULT_LOOPBACK_HOSTS.has(host)) return true
  const v4 = ipv4ToInt(host)
  if (v4 !== null && ((v4 & 0xff000000) >>> 0) === 0x7f000000) return true
  const rules = Array.isArray(allowlist) && allowlist.length > 0 && typeof allowlist[0] === 'object'
    ? allowlist
    : parseHttpAllowlist(allowlist, env)
  return matchesRules(host, rules)
}

function isNoProxyMatched(url, env = process.env) {
  const raw = String(env?.NO_PROXY || env?.no_proxy || '').trim()
  if (!raw) return false
  const host = normalizeHostname(url.hostname)
  const port = url.port || (url.protocol === 'https:' || url.protocol === 'wss:' ? '443' : '80')
  const entries = raw.split(',').map((s) => s.trim()).filter(Boolean)
  for (const entry of entries) {
    if (entry === '*') return true
    // Support CIDR in NO_PROXY
    if (entry.includes('/')) {
      try {
        if (matchesRules(host, [parseCidrRule(entry)])) return true
      } catch {}
      continue
    }
    let pattern = entry
    let patternPort = ''
    if (!pattern.startsWith('[') && pattern.includes(':') && pattern.indexOf(':') === pattern.lastIndexOf(':')) {
      const idx = pattern.lastIndexOf(':')
      patternPort = pattern.slice(idx + 1)
      pattern = pattern.slice(0, idx)
    }
    if (patternPort && patternPort !== port) continue
    const clean = normalizeHostname(pattern)
    if (!clean) continue
    if (clean.startsWith('.')) {
      const suffix = clean.slice(1)
      if (host === suffix || host.endsWith(`.${suffix}`)) return true
    } else if (host === clean || host.endsWith(`.${clean}`)) {
      return true
    }
  }
  return false
}

/**
 * 按目标协议读取 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY（大小写兼容）及 NO_PROXY 例外。
 * 返回规范化的代理 URL 字符串，或 null（直连）。
 */
export function resolveProxyForUrl(targetUrl, env = process.env) {
  if (!env) return null
  const url = targetUrl instanceof URL ? targetUrl : new URL(String(targetUrl))
  if (isNoProxyMatched(url, env)) return null
  const proto = url.protocol.toLowerCase()
  let raw = ''
  if (proto === 'https:' || proto === 'wss:') {
    raw = env.HTTPS_PROXY || env.https_proxy || env.ALL_PROXY || env.all_proxy || ''
  } else if (proto === 'http:' || proto === 'ws:') {
    raw = env.HTTP_PROXY || env.http_proxy || env.ALL_PROXY || env.all_proxy || ''
  }
  const trimmed = String(raw || '').trim()
  if (!trimmed) return null
  try {
    const parsed = new URL(trimmed.includes('://') ? trimmed : `http://${trimmed}`)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
    return parsed.toString()
  } catch {
    return null
  }
}

function buildProxyAuthHeader(proxyUrl) {
  if (!proxyUrl.username && !proxyUrl.password) return null
  const creds = `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`
  return `Basic ${Buffer.from(creds, 'utf8').toString('base64')}`
}

/**
 * 通过 HTTP/HTTPS 代理建立到 targetHost:targetPort 的原始 CONNECT 隧道 socket（供 TLS/WS 升级使用）。
 */
export function openProxyConnectTunnel(proxyUrlStr, targetHost, targetPort, { timeoutMs = 15_000 } = {}) {
  const proxyUrl = new URL(proxyUrlStr)
  const secureProxy = proxyUrl.protocol === 'https:'
  const proxyHost = proxyUrl.hostname.replace(/^\[|\]$/g, '')
  const proxyPort = Number(proxyUrl.port || (secureProxy ? 443 : 80))
  const hostHeader = targetHost.includes(':') ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`
  return new Promise((resolve, reject) => {
    const socket = secureProxy
      ? tls.connect({ host: proxyHost, port: proxyPort, servername: proxyHost })
      : net.connect({ host: proxyHost, port: proxyPort })
    let settled = false
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      socket.destroy()
      reject(new Error(`代理 CONNECT 超时 (${proxyHost}:${proxyPort})`))
    }, timeoutMs)
    const onFail = (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      reject(err)
    }
    socket.once('error', onFail)
    socket.once(secureProxy ? 'secureConnect' : 'connect', () => {
      const lines = [
        `CONNECT ${hostHeader} HTTP/1.1`,
        `Host: ${hostHeader}`,
      ]
      const auth = buildProxyAuthHeader(proxyUrl)
      if (auth) lines.push(`Proxy-Authorization: ${auth}`)
      lines.push('Connection: keep-alive')
      socket.write(`${lines.join('\r\n')}\r\n\r\n`)
    })
    let buf = Buffer.alloc(0)
    const onData = (chunk) => {
      buf = buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([buf, chunk])
      const split = buf.indexOf('\r\n\r\n')
      if (split === -1) {
        if (buf.length > 32 * 1024) onFail(new Error('代理响应头过大'))
        return
      }
      socket.removeListener('data', onData)
      socket.removeListener('error', onFail)
      const statusLine = buf.subarray(0, split).toString('latin1').split('\r\n')[0] || ''
      if (!/^HTTP\/1\.[01] 2\d\d\b/i.test(statusLine)) {
        socket.destroy()
        clearTimeout(timer)
        settled = true
        reject(new Error(`代理 CONNECT 失败: ${statusLine}`))
        return
      }
      settled = true
      clearTimeout(timer)
      const leftover = buf.subarray(split + 4)
      if (leftover.length > 0) socket.unshift(leftover)
      resolve(socket)
    }
    socket.on('data', onData)
  })
}

function makeSimpleResponse(statusCode, rawHeaders, bodyBuf) {
  const headers = new Headers()
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    if (v === undefined) continue
    if (Array.isArray(v)) {
      for (const item of v) headers.append(k, String(item))
    } else {
      headers.set(k, String(v))
    }
  }
  const bytes = Buffer.isBuffer(bodyBuf) ? bodyBuf : Buffer.from(bodyBuf || '')
  return {
    ok: statusCode >= 200 && statusCode < 300,
    status: statusCode,
    statusText: http.STATUS_CODES[statusCode] || '',
    headers,
    getSetCookie: () => (typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : []),
    async arrayBuffer() {
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
    },
    async text() {
      return bytes.toString('utf8')
    },
    async json() {
      return JSON.parse(bytes.toString('utf8'))
    },
  }
}

/**
 * 代理感知 fetch：无匹配代理时直接走全局 fetch；
 * 有 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY（且未命中 NO_PROXY）时通过代理发起请求。
 */
export async function fetchWithProxy(targetUrl, init = {}, { env = process.env, proxyUrl = undefined, timeoutMs = 15_000 } = {}) {
  const url = targetUrl instanceof URL ? targetUrl : new URL(String(targetUrl))
  const resolvedProxy = proxyUrl !== undefined ? proxyUrl : resolveProxyForUrl(url, env)
  if (!resolvedProxy) {
    return fetch(url, init)
  }
  const secure = url.protocol === 'https:'
  const targetHost = url.hostname.replace(/^\[|\]$/g, '')
  const targetPort = Number(url.port || (secure ? 443 : 80))
  const method = String(init.method || 'GET').toUpperCase()
  const headers = {}
  const initHeaders = init.headers
  if (initHeaders instanceof Headers) {
    initHeaders.forEach((v, k) => { headers[k] = v })
  } else if (Array.isArray(initHeaders)) {
    for (const [k, v] of initHeaders) headers[k] = v
  } else if (initHeaders && typeof initHeaders === 'object') {
    for (const [k, v] of Object.entries(initHeaders)) {
      if (v !== undefined && v !== null) headers[k] = String(v)
    }
  }
  const body = init.body === undefined || init.body === null
    ? null
    : (Buffer.isBuffer(init.body) ? init.body : Buffer.from(String(init.body), 'utf8'))
  if (body && !Object.keys(headers).some((k) => k.toLowerCase() === 'content-length')) {
    headers['Content-Length'] = String(body.length)
  }

  const doAbort = (err, req, socket) => {
    try { req?.destroy?.(err) } catch {}
    try { socket?.destroy?.() } catch {}
  }

  if (secure) {
    const tunnelSocket = await openProxyConnectTunnel(resolvedProxy, targetHost, targetPort, { timeoutMs })
    return new Promise((resolve, reject) => {
      const tlsSocket = tls.connect({ socket: tunnelSocket, servername: targetHost })
      let req
      const signal = init.signal
      const onAbort = () => doAbort(signal.reason || new Error('Request aborted'), req, tlsSocket)
      if (signal) {
        if (signal.aborted) {
          onAbort()
          reject(signal.reason || new Error('Request aborted'))
          return
        }
        signal.addEventListener('abort', onAbort, { once: true })
      }
      const cleanup = () => {
        if (signal) signal.removeEventListener('abort', onAbort)
      }
      req = https.request({
        host: targetHost,
        port: targetPort,
        method,
        path: `${url.pathname}${url.search}`,
        headers: { Host: url.host, ...headers },
        createConnection: () => tlsSocket,
      }, (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          cleanup()
          resolve(makeSimpleResponse(res.statusCode || 0, res.headers, Buffer.concat(chunks)))
        })
        res.on('error', (err) => { cleanup(); reject(err) })
      })
      req.setTimeout(timeoutMs, () => req.destroy(new Error('Proxy HTTPS request timeout')))
      req.on('error', (err) => { cleanup(); reject(err) })
      if (body) req.write(body)
      req.end()
    })
  }

  // Plain HTTP via forward proxy
  const proxy = new URL(resolvedProxy)
  const proxyClient = proxy.protocol === 'https:' ? https : http
  const proxyAuth = buildProxyAuthHeader(proxy)
  if (proxyAuth) headers['Proxy-Authorization'] = proxyAuth
  return new Promise((resolve, reject) => {
    let req
    const signal = init.signal
    const onAbort = () => doAbort(signal.reason || new Error('Request aborted'), req)
    if (signal) {
      if (signal.aborted) {
        onAbort()
        reject(signal.reason || new Error('Request aborted'))
        return
      }
      signal.addEventListener('abort', onAbort, { once: true })
    }
    const cleanup = () => {
      if (signal) signal.removeEventListener('abort', onAbort)
    }
    req = proxyClient.request({
      hostname: proxy.hostname.replace(/^\[|\]$/g, ''),
      port: Number(proxy.port || (proxy.protocol === 'https:' ? 443 : 80)),
      method,
      path: url.toString(),
      headers: { Host: url.host, ...headers },
    }, (res) => {
      const chunks = []
      res.on('data', (c) => chunks.push(c))
      res.on('end', () => {
        cleanup()
        resolve(makeSimpleResponse(res.statusCode || 0, res.headers, Buffer.concat(chunks)))
      })
      res.on('error', (err) => { cleanup(); reject(err) })
    })
    req.setTimeout(timeoutMs, () => req.destroy(new Error('Proxy HTTP request timeout')))
    req.on('error', (err) => { cleanup(); reject(err) })
    if (body) req.write(body)
    req.end()
  })
}
