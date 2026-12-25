/**
 * Built-in physical host-screen sharing for acdRemote.
 *
 * Reuses the dsh-quay-bot `host-screen` module and its original interface:
 *   WS   /botmode/api/host-screen/ws       (DSHV screen frames + input back)
 *   HTTP /botmode/api/host-screen/state
 *   HTTP /botmode/api/host-screen/config
 *   HTTP /botmode/api/host-screen/takeover|release
 *
 * The module's native daemon does the actual capture (ScreenCaptureKit on macOS,
 * DXGI/Media Foundation on Windows, X11/ffmpeg on Linux). acdRemote only embeds it,
 * owns enable/disable settings, and exposes it on a token-protected loopback bridge
 * that the relay edge can route to under its existing E2E session.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { existsSync } from 'node:fs'
import http from 'node:http'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
export const DEFAULT_HOST_SCREEN_ROOT = resolve(HERE, '..', '..', 'modules', 'host-screen')
const HOST_SCREEN_PREFIX = '/botmode/api/host-screen'
const INTERNAL_TOKEN_HEADER = 'x-acd-host-screen-token'
const MAX_JSON_BYTES = 64 * 1024

function safeEqualText(a, b) {
  const left = Buffer.from(String(a || ''), 'utf8')
  const right = Buffer.from(String(b || ''), 'utf8')
  return left.length === right.length && left.length > 0 && timingSafeEqual(left, right)
}

function sendJson(res, status, body) {
  if (res.headersSent) return
  const data = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(data),
  })
  res.end(data)
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    req.on('data', (chunk) => {
      total += chunk.length
      if (total > MAX_JSON_BYTES) {
        req.destroy()
        reject(new Error('request body too large'))
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim()
      if (!raw) return resolve({})
      try { resolve(JSON.parse(raw)) } catch { reject(new Error('invalid json')) }
    })
    req.on('error', reject)
  })
}

function rejectUpgrade(socket, status, text) {
  try {
    socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
  } catch {}
  try { socket.destroy() } catch {}
}

export function createHostScreenService({
  homeDir,
  moduleRoot = DEFAULT_HOST_SCREEN_ROOT,
  logger = null,
  getSettings = () => ({ hostScreen: { enabled: false } }),
  saveSettings = async () => {},
  port = undefined,
  source = '',
} = {}) {
  const root = resolve(moduleRoot)
  const internalToken = randomBytes(32).toString('hex')
  let bridge = null
  let bridgePromise = null
  let server = null
  let serverPromise = null
  let target = null

  function headerToken(req) {
    return String(req.headers?.[INTERNAL_TOKEN_HEADER] || '')
  }

  function authorized(req) {
    return safeEqualText(headerToken(req), internalToken)
  }

  async function loadBridge() {
    if (bridge) return bridge
    if (!bridgePromise) {
      bridgePromise = (async () => {
        const entry = join(root, 'host', 'bridge.js')
        if (!existsSync(entry)) throw new Error(`未找到内置主屏幕模块: ${entry}`)
        const { HostScreenBridge } = await import(pathToFileURL(entry).href)
        const instance = new HostScreenBridge({
          logger,
          cacheRoot: join(homeDir, 'host-screen'),
          getSettings,
          saveSettings,
          ...(Number.isFinite(Number(port)) && Number(port) > 0 ? { port: Number(port) } : {}),
          ...(source ? { source } : {}),
        })
        if (!instance || typeof instance.handleWsUpgrade !== 'function') {
          throw new Error('内置主屏幕模块缺少 HostScreenBridge 接口')
        }
        bridge = instance
        return bridge
      })()
      bridgePromise = bridgePromise.catch((error) => {
        bridgePromise = null
        throw error
      })
    }
    return bridgePromise
  }

  async function handleHttp(req, res) {
    if (!authorized(req)) {
      sendJson(res, 403, { ok: false, error: 'forbidden' })
      return
    }
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    const route = url.pathname.startsWith(HOST_SCREEN_PREFIX)
      ? url.pathname.slice(HOST_SCREEN_PREFIX.length)
      : ''
    const method = String(req.method || 'GET').toUpperCase()
    try {
      if (route === '/state' && method === 'GET') {
        sendJson(res, 200, bridge.getState())
        return
      }
      if (route === '/config' && method === 'GET') {
        sendJson(res, 200, { ok: true, config: bridge.getConfig() })
        return
      }
      if (route === '/config' && (method === 'PUT' || method === 'POST')) {
        const body = await readJson(req)
        const state = await bridge.setConfig(body || {})
        sendJson(res, 200, state)
        return
      }
      if (route === '/takeover' && method === 'POST') {
        const body = await readJson(req)
        const result = bridge.acquireTakeover({
          clientId: String(body?.clientId || ''),
          label: String(body?.label || 'viewer'),
          force: body?.force === true,
        })
        sendJson(res, result.status || (result.ok ? 200 : 409), { ...result, state: bridge.getState() })
        return
      }
      if (route === '/release' && method === 'POST') {
        const body = await readJson(req)
        const result = bridge.releaseTakeover({
          clientId: String(body?.clientId || ''),
          force: body?.force === true,
        })
        sendJson(res, result.status || (result.ok ? 200 : 409), { ...result, state: bridge.getState() })
        return
      }
      if (route === '/ws') {
        sendJson(res, 426, { ok: false, error: 'upgrade_required' })
        return
      }
      sendJson(res, 404, { ok: false, error: 'not_found' })
    } catch (error) {
      const message = String(error?.message || error)
      logger?.warn?.(`[host-screen] internal request failed: ${message}`)
      sendJson(res, 400, { ok: false, error: message })
    }
  }

  async function startServer() {
    if (target) return target
    if (serverPromise) return serverPromise
    serverPromise = new Promise((resolveListen, rejectListen) => {
      const instance = http.createServer((req, res) => { void handleHttp(req, res) })
      instance.on('upgrade', (req, socket, head) => {
        if (!authorized(req)) {
          rejectUpgrade(socket, 403, 'Forbidden')
          return
        }
        let pathname = ''
        try { pathname = new URL(req.url || '/', 'http://127.0.0.1').pathname } catch {}
        if (pathname !== `${HOST_SCREEN_PREFIX}/ws`) {
          rejectUpgrade(socket, 404, 'Not Found')
          return
        }
        Promise.resolve(bridge.handleWsUpgrade({ req, socket, head })).catch((error) => {
          logger?.warn?.(`[host-screen] ws bridge failed: ${String(error?.message || error)}`)
          rejectUpgrade(socket, 502, 'Bad Gateway')
        })
      })
      instance.once('error', rejectListen)
      instance.listen(0, '127.0.0.1', () => {
        instance.off('error', rejectListen)
        const address = instance.address()
        if (!address || typeof address !== 'object') {
          rejectListen(new Error('无法创建主屏幕内部桥接服务'))
          return
        }
        server = instance
        target = { host: '127.0.0.1', port: address.port, token: internalToken }
        resolveListen(target)
      })
    }).catch((error) => {
      serverPromise = null
      throw error
    })
    return serverPromise
  }

  async function start() {
    const current = await loadBridge()
    const bridgeTarget = await startServer()
    if (current.isEnabled()) {
      // Pre-provision the native capture engine so the first viewer does not wait
      // for compile/download. It does not start screen capture until a viewer connects.
      void current.warmUp().catch((error) => {
        logger?.warn?.(`[host-screen] warmUp failed: ${String(error?.message || error)}`)
      })
    }
    return bridgeTarget
  }

  function getSnapshot() {
    if (!bridge || typeof bridge.getState !== 'function') return null
    try { return bridge.getState() } catch { return null }
  }

  async function setConfig(patch = {}) {
    const current = await loadBridge()
    return current.setConfig(patch)
  }

  async function shutdown() {
    if (serverPromise) {
      try { await serverPromise } catch {}
    }
    if (server) {
      try { server.close() } catch {}
      try { server.closeAllConnections?.() } catch {}
    }
    if (bridge) {
      try { await bridge.shutdown() } catch {}
    }
    server = null
    serverPromise = null
    target = null
    bridge = null
    bridgePromise = null
  }

  return {
    kind: 'host-screen',
    moduleRoot: root,
    getSnapshot,
    setConfig,
    start,
    shutdown,
  }
}
