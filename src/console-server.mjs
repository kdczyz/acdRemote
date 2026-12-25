/**
 * acdRemote 桌面控制台本地服务（严格仅监听 127.0.0.1）。
 *
 * 安全边界：
 *   - 仅绑定 loopback 127.0.0.1；
 *   - 校验 Host/Origin 防止 DNS rebinding 与跨站网页调用；
 *   - 每次启动生成随机 session token（Cookie HttpOnly SameSite=Strict + X-Acd-Token）；
 *   - 绝不向 UI 返回 agentSecret / accountTicketSecret / 明文密码。
 */
import http from 'node:http'
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ALL_RELAY_URLS } from './core/relay-router.mjs'

const __dirname = dirname(fileURLToPath(import.meta.url))
const UI_DIR = join(__dirname, 'ui')
const COOKIE_NAME = 'acd_console_sid'

const STATIC_ASSETS = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'application/javascript; charset=utf-8' },
}

function parseCookies(header) {
  const out = {}
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=')
    if (idx < 0) continue
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim()
  }
  return out
}

function safeEq(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8')
  const bufB = Buffer.from(String(b || ''), 'utf8')
  return bufA.length === bufB.length && bufA.length > 0 && timingSafeEqual(bufA, bufB)
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extraHeaders,
  })
  res.end(body)
}

function readJson(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    req.on('data', (chunk) => {
      total += chunk.length
      if (total > limit) {
        req.destroy()
        reject(new Error('请求体过大'))
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim()
      if (!raw) return resolve({})
      try { resolve(JSON.parse(raw)) } catch { reject(new Error('JSON 格式错误')) }
    })
    req.on('error', reject)
  })
}

export function createConsoleServer({ runtime, port = 0, logger = console } = {}) {
  const sessionToken = randomBytes(24).toString('base64url')
  const sseClients = new Set()
  let boundPort = port

  const isLocalHostHeader = (hostHeader) => {
    const clean = String(hostHeader || '').trim().toLowerCase()
    if (!clean) return false
    const hostOnly = clean.replace(/:\d+$/u, '')
    return hostOnly === '127.0.0.1' || hostOnly === 'localhost'
  }

  const isAllowedOrigin = (req) => {
    const origin = String(req.headers.origin || '').trim()
    if (!origin) return true
    try {
      const parsed = new URL(origin)
      return (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
        && (!boundPort || Number(parsed.port || 80) === boundPort)
    } catch {
      return false
    }
  }

  const isAuthed = (req, url) => {
    const cookies = parseCookies(req.headers.cookie)
    const headerToken = String(req.headers['x-acd-token'] || '')
    const queryToken = String(url.searchParams.get('token') || '')
    return safeEq(cookies[COOKIE_NAME], sessionToken) || safeEq(headerToken, sessionToken) || safeEq(queryToken, sessionToken)
  }

  const broadcastEvent = (event, data) => {
    const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`
    for (const res of sseClients) {
      if (res.writableEnded) {
        sseClients.delete(res)
        continue
      }
      try { res.write(payload) } catch { sseClients.delete(res) }
    }
  }

  const onStatus = (status) => broadcastEvent('status', status)
  const onLog = (log) => broadcastEvent('log', log)
  runtime.on('status', onStatus)
  runtime.on('log', onLog)

  const server = http.createServer(async (req, res) => {
    if (!isLocalHostHeader(req.headers.host)) {
      return sendJson(res, 403, { error: 'forbidden_host' })
    }
    if (!isAllowedOrigin(req)) {
      return sendJson(res, 403, { error: 'forbidden_origin' })
    }

    const url = new URL(req.url || '/', `http://127.0.0.1:${boundPort || 80}`)
    const { pathname } = url
    const method = String(req.method || 'GET').toUpperCase()

    // 静态页面与脚本：通过随机 token 入口种 HttpOnly SameSite=Strict 会话 Cookie
    if (method === 'GET' && STATIC_ASSETS[pathname]) {
      const asset = STATIC_ASSETS[pathname]
      const headers = {
        'content-type': asset.type,
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:;",
      }
      if (pathname === '/' || pathname === '/index.html') {
        const queryTok = String(url.searchParams.get('token') || '')
        if (safeEq(queryTok, sessionToken)) {
          headers['set-cookie'] = `${COOKIE_NAME}=${sessionToken}; Path=/; HttpOnly; SameSite=Strict`
        } else if (!isAuthed(req, url)) {
          // 首次打开本机控制台（无 query token）允许直接种 Cookie，避免本地用户体验受阻；
          // 跨站网页因 SameSite=Strict + Origin 校验仍无法读取或提交任何操作。
          headers['set-cookie'] = `${COOKIE_NAME}=${sessionToken}; Path=/; HttpOnly; SameSite=Strict`
        }
      }
      const content = readFileSync(join(UI_DIR, asset.file))
      res.writeHead(200, headers)
      res.end(content)
      return
    }

    if (!pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: 'not_found' })
    }

    if (!isAuthed(req, url)) {
      return sendJson(res, 401, { error: 'unauthorized' })
    }

    try {
      if (method === 'GET' && pathname === '/api/status') {
        return sendJson(res, 200, {
          ok: true,
          status: runtime.getStatus(),
          relayPresets: ALL_RELAY_URLS,
          logs: runtime.logs.slice(-100),
        })
      }

      if (method === 'GET' && pathname === '/api/events') {
        res.writeHead(200, {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache, no-transform',
          connection: 'keep-alive',
        })
        res.write(`event: status\ndata: ${JSON.stringify(runtime.getStatus())}\n\n`)
        sseClients.add(res)
        req.on('close', () => sseClients.delete(res))
        return
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJson(req)
        const status = await runtime.login(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/auth/send-code') {
        const body = await readJson(req)
        const result = await runtime.sendCode(body)
        return sendJson(res, 200, result)
      }
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJson(req)
        const status = await runtime.register(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/auth/import-cookie') {
        const body = await readJson(req)
        const status = await runtime.importCookie(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/auth/manual') {
        const body = await readJson(req)
        const status = await runtime.configureManual(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/auth/github') {
        const body = await readJson(req)
        const status = await runtime.loginWithGitHub(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/auth/github/cancel') {
        return sendJson(res, 200, runtime.cancelGitHubLogin())
      }
      if (method === 'POST' && pathname === '/api/auth/logout') {
        const status = await runtime.logout()
        return sendJson(res, 200, { ok: true, status })
      }

      if (method === 'POST' && pathname === '/api/relay/start') {
        const status = await runtime.start()
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/relay/stop') {
        const status = await runtime.stop()
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/relay/restart') {
        const status = await runtime.restart()
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/probes/refresh') {
        const status = await runtime.refreshProbes()
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/virtual-screen/start') {
        const status = await runtime.ensureVirtualScreen()
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/host-screen/config') {
        const body = await readJson(req)
        const status = await runtime.setHostScreenConfig(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/diagnostics') {
        const report = await runtime.runDiagnostics()
        return sendJson(res, 200, { ok: true, report })
      }
      if (method === 'POST' && pathname === '/api/settings') {
        const body = await readJson(req)
        const status = await runtime.updateSettings(body)
        return sendJson(res, 200, { ok: true, status })
      }
      if (method === 'POST' && pathname === '/api/security/password') {
        const body = await readJson(req)
        if (body.clear) {
          return sendJson(res, 200, runtime.clearConnectPassword())
        }
        return sendJson(res, 200, runtime.setConnectPassword(body.password))
      }
      if (method === 'POST' && pathname === '/api/security/hermes-auth') {
        const body = await readJson(req)
        const result = await runtime.setHermesAuth({
          username: body.username,
          password: body.password,
        })
        return sendJson(res, 200, { ok: true, result, status: runtime.getStatus() })
      }
      if (method === 'GET' && pathname === '/api/account/hosts') {
        const result = await runtime.syncAccountHosts()
        return sendJson(res, 200, result)
      }
      const remoteMatch = pathname.match(/^\/api\/remotes\/(dsh|antigravity|codex|hermes)\/(bind|unbind)$/)
      if (method === 'POST' && remoteMatch) {
        const [, agentType, action] = remoteMatch
        const result = action === 'unbind'
          ? await runtime.unbindAgentRemote(agentType)
          : await runtime.bindAgentRemote(agentType)
        return sendJson(res, 200, result)
      }
      if (method === 'POST' && pathname === '/api/logs/clear') {
        runtime.logs = []
        return sendJson(res, 200, { ok: true })
      }

      return sendJson(res, 404, { error: 'not_found' })
    } catch (err) {
      logger.warn?.('[acdRemote:console] request failed:', String(err?.message || err))
      return sendJson(res, 400, { ok: false, error: String(err?.message || err) })
    }
  })

  return {
    server,
    token: sessionToken,
    listen(targetPort = port) {
      return new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(targetPort, '127.0.0.1', () => {
          server.removeListener('error', reject)
          const addr = server.address()
          boundPort = typeof addr === 'object' && addr ? addr.port : targetPort
          resolve({
            host: '127.0.0.1',
            port: boundPort,
            url: `http://127.0.0.1:${boundPort}/?token=${sessionToken}`,
            bareUrl: `http://127.0.0.1:${boundPort}`,
          })
        })
      })
    },
    close() {
      runtime.off('status', onStatus)
      runtime.off('log', onLog)
      for (const res of sseClients) {
        try { res.end() } catch {}
      }
      sseClients.clear()
      return new Promise((resolve) => {
        server.close(() => resolve())
        server.closeAllConnections?.()
      })
    },
  }
}
