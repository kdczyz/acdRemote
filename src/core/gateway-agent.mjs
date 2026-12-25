#!/usr/bin/env node
/**
 * DSH Gateway Agent — 高性能本机反向连接客户端（对接中心 Cloudflare Worker 中转）
 *
 * 性能优化特性（v2 协议）：
 *   1. 二进制帧直传（[0x44][type][u16 metaLen][metaJSON][rawBytes]），零 Base64 膨胀、零逐字节拷贝；
 *   2. 隧道上行极速 gzip（level 1，<1ms），对 JSON/JS/HTML/CSS/SVG 压缩率 80%~92%，大幅缓解家用宽带上行瓶颈；
 *   3. 双优先级发送调度器 + 64KB 小分片交错发送：实时 WS 帧（/api/remote.mux、虚拟屏）与轻量 API 永远插队先发，消除队头阻塞；
 *   4. 本地 127.0.0.1:44691 持久化 HTTP keep-alive 连接池；
 *   5. 20s 应用层心跳（Worker Hibernation Auto-Response 零成本保活）+ 指数退避重连 + 4000 顶替防互踢。
 */
import http from 'node:http'
import { createGzip, gzipSync } from 'node:zlib'
import { mkdirSync, readFileSync, writeFileSync, renameSync, chmodSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { connectWebSocket } from './ws.mjs'
import { startLanDirectReporter, startLanDirectServer } from './lan-direct.mjs'
import {
  buildRelayCandidateList,
  createRelayCircuitBreaker,
  isImmediateTripError,
} from './relay-router.mjs'

const CHUNK_BYTES = 64 * 1024
const HIGH_PRIO_MAX_RES = 32 * 1024
const GZIP_MIN_BYTES = 1024
const GZIP_LEVEL = 4
const BULK_BACKPRESSURE_BYTES = 256 * 1024
const MEDIA_BACKPRESSURE_BYTES = 256 * 1024
const MEDIA_QUEUE_HIGH_BYTES = 2 * 1024 * 1024
const HEARTBEAT_INTERVAL_MS = 15_000
const HEARTBEAT_TIMEOUT_RT_MS = 45_000
const HEARTBEAT_TIMEOUT_BULK_MS = 90_000
const INITIAL_BACKOFF_MS = 300
const MAX_BACKOFF_MS = 10_000
const MAX_WS_QUEUE = 512
const MAX_REQ_BODY_BYTES = 64 * 1024 * 1024

const BIN_MAGIC = 0x44 // 'D'
const BIN_TYPE = {
  REQ: 0x01,
  REQ_CHUNK: 0x02,
  RES: 0x11,
  RES_CHUNK: 0x12,
  WS_BIN: 0x21,
}

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304])

export function encodeBinFrame(type, meta, payloadBuf) {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8')
  const body = payloadBuf && payloadBuf.length > 0 ? payloadBuf : null
  const out = Buffer.allocUnsafe(4 + metaBuf.length + (body ? body.length : 0))
  out[0] = BIN_MAGIC
  out[1] = type
  out.writeUInt16BE(metaBuf.length, 2)
  metaBuf.copy(out, 4)
  if (body) body.copy(out, 4 + metaBuf.length)
  return out
}

export function decodeBinFrame(buf) {
  if (!buf || buf.length < 4 || buf[0] !== BIN_MAGIC) return null
  const type = buf[1]
  const metaLen = buf.readUInt16BE(2)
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

function stripGatewayRoutingCookie(cookieHeader) {
  if (!cookieHeader || typeof cookieHeader !== 'string') return ''
  return cookieHeader
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith('dsh-auth-gw-host=') && !s.startsWith('dsh_gw_host='))
    .join('; ')
}

function toWssAgentUrl(gatewayUrl, hostId) {
  const parsed = new URL(gatewayUrl)
  const proto = parsed.protocol === 'http:' || parsed.protocol === 'ws:' ? 'ws:' : 'wss:'
  return `${proto}//${parsed.host}/agent/${encodeURIComponent(hostId)}`
}

function writeJsonAtomicSync(filePath, payload) {
  try {
    mkdirSync(dirname(filePath), { recursive: true })
    const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`
    writeFileSync(tmp, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
    if (process.platform !== 'win32') {
      try { chmodSync(tmp, 0o600) } catch {}
    }
    renameSync(tmp, filePath)
  } catch {}
}

function sanitizeResponseHeaders(headers) {
  const out = {}
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined) continue
    const lower = k.toLowerCase()
    if (lower === 'transfer-encoding' || lower === 'connection' || lower === 'keep-alive') continue
    out[lower] = v
  }
  return out
}

function shouldStreamImmediately(headers) {
  const ct = String(headers?.['content-type'] || '').toLowerCase()
  return ct.includes('text/event-stream') || ct.includes('application/octet-stream')
}

function isCompressibleResponse(status, headers, clientAcceptsGzip) {
  if (!clientAcceptsGzip) return false
  if (NULL_BODY_STATUSES.has(status)) return false
  if (headers['content-encoding']) return false
  const ct = String(headers['content-type'] || '').toLowerCase()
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

function isMediaWsPath(rawPath, headers = {}) {
  const hint = String(headers?.['x-dsh-lane'] || headers?.['X-DSH-Lane'] || '').trim().toLowerCase()
  if (hint === 'media') return true
  const raw = String(rawPath || '/').split('?')[0]
  return (
    raw.startsWith('/botmode/api/host-screen/ws')
    || raw.startsWith('/botmode/api/screen/ws')
    || raw.startsWith('/ws/screens/')
  )
}

export function createGatewayAgent({
  gatewayUrl,
  candidateUrls = null,
  hostId,
  secret,
  localHost = '127.0.0.1',
  localPort = 44691,
  e2eStrict = false,
  agentType = '',
  capabilities = [],
  lanes = ['rt', 'media', 'bulk'],
  lanDirect = process.env.DSH_REMOTE_LAN_DIRECT !== '0',
  lanPort = Number(process.env.DSH_REMOTE_LAN_PORT || 0),
  connectTimeoutMs = Number(process.env.DSH_REMOTE_CONNECT_TIMEOUT_MS || 8_000),
  failoverDelayMs = 250,
  circuitFailureThreshold = 2,
  circuitCooldownMs = 60_000,
  configPath = null,
  statusPath = null,
  logger = console,
} = {}) {
  if (!gatewayUrl || !hostId || !secret) {
    throw new Error('gatewayUrl, hostId, secret are required')
  }

  const laneNames = Array.isArray(lanes) && lanes.length > 0 ? [...new Set(lanes)] : ['rt', 'media', 'bulk']
  const cleanAgentType = String(agentType || '').trim().toLowerCase()
  const cleanCapabilities = Array.isArray(capabilities)
    ? [...new Set(capabilities.map((c) => String(c || '').trim()).filter(Boolean))]
    : []
  const configuredGatewayUrl = String(gatewayUrl).trim().replace(/\/+$/u, '')
  const resolvedCandidateUrls = Array.isArray(candidateUrls) && candidateUrls.length > 0
    ? [...new Set(candidateUrls.map((u) => String(u || '').trim().replace(/\/+$/u, '')).filter(Boolean))]
    : buildRelayCandidateList(configuredGatewayUrl)
  if (!resolvedCandidateUrls.includes(configuredGatewayUrl)) {
    resolvedCandidateUrls.unshift(configuredGatewayUrl)
  }
  const circuit = createRelayCircuitBreaker({
    failureThreshold: Math.max(1, Number(circuitFailureThreshold) || 2),
    baseCooldownMs: Math.max(1_000, Number(circuitCooldownMs) || 60_000),
  })
  let activeGatewayUrl = resolvedCandidateUrls[0]
  let wssUrl = toWssAgentUrl(activeGatewayUrl, hostId)
  let failoverCount = 0
  let lastFailoverAt = null
  const switchActiveGateway = (nextUrl, reason = '') => {
    const clean = String(nextUrl || '').trim().replace(/\/+$/u, '')
    if (!clean || clean === activeGatewayUrl) return false
    const prev = activeGatewayUrl
    activeGatewayUrl = clean
    wssUrl = toWssAgentUrl(activeGatewayUrl, hostId)
    failoverCount += 1
    lastFailoverAt = new Date().toISOString()
    logger.warn?.(`[agent] relay failover ${prev} -> ${clean}${reason ? ` (${reason})` : ''}`)
    return true
  }
  const pickNextGatewayUrl = () => {
    const ordered = circuit.orderCandidates(resolvedCandidateUrls)
    return ordered[0] || activeGatewayUrl
  }
  const localHttpAgent = new http.Agent({ keepAlive: true, maxSockets: 64, keepAliveMsecs: 30_000 })
  const bridges = new Map() // id -> { ws, queue, open, closed }
  const incomingReqs = new Map() // id -> { method, path, headers, chunks, totalBytes }

  let stopped = false
  let webrtcResponder = null
  let reconnects = 0
  let connectedAt = null
  let lastError = null
  // 认证类失败（401/403/4003）单列出来：它和网络抖动不是一类问题，界面必须给用户可执行的判断，
  // 不能只丢一个含 "403" 的字符串让人去猜「密钥被轮换」。
  let authError = null
  let currentE2eStrict = Boolean(e2eStrict)
  let lanServer = null
  let lanReporter = null
  let lanStartPromise = null

  // 每条泳道独立的连接状态与双优先级发送队列，避免跨境单 TCP 丢包时大块传输拖垮实时 WS
  const laneMap = new Map() // laneName -> laneObj
  const wsToLane = new WeakMap() // ws -> laneObj

  const readLatestE2eStrict = () => {
    if (!configPath) return currentE2eStrict
    try {
      const cfg = JSON.parse(readFileSync(configPath, 'utf8'))
      if (typeof cfg?.e2e?.strict === 'boolean') return cfg.e2e.strict
    } catch {}
    return currentE2eStrict
  }

  const clearLaneQueues = (lane) => {
    lane.highQueue = []
    lane.mediaQueue = []
    lane.mediaBytes = 0
    lane.bulkQueue = []
    lane.draining = false
    if (lane.drainTimer) {
      clearTimeout(lane.drainTimer)
      lane.drainTimer = null
    }
  }

  const scheduleLaneDrain = (lane) => {
    if (lane.draining) return
    lane.draining = true
    setImmediate(() => drainLaneQueues(lane))
  }

  const drainLaneQueues = (lane) => {
    lane.draining = false
    const ws = lane.ws
    if (!ws || ws.closed) {
      clearLaneQueues(lane)
      return
    }
    // 高优先级帧（ping、控制帧、RPC、键鼠输入）始终优先下发
    while (lane.highQueue.length > 0) {
      const item = lane.highQueue.shift()
      if (item.bin) ws.sendBinary(item.data)
      else ws.sendText(item.data)
    }
    // 媒体视频帧走独立背压队列（≤ 256KB），绝不饿死心跳与键鼠控制
    let mediaSent = 0
    while (lane.mediaQueue.length > 0 && mediaSent < 8) {
      const bufferedBytes = Number(ws.socket?.writableLength || 0)
      if (bufferedBytes > MEDIA_BACKPRESSURE_BYTES) {
        if (!lane.drainTimer) {
          const resume = () => {
            if (lane.drainTimer) {
              clearTimeout(lane.drainTimer)
              lane.drainTimer = null
            }
            lane.lastDrainAt = Date.now()
            scheduleLaneDrain(lane)
          }
          ws.socket?.once?.('drain', resume)
          lane.drainTimer = setTimeout(() => {
            lane.drainTimer = null
            ws.socket?.removeListener?.('drain', resume)
            scheduleLaneDrain(lane)
          }, 25)
          lane.drainTimer.unref?.()
        }
        return
      }
      const item = lane.mediaQueue.shift()
      lane.mediaBytes = Math.max(0, lane.mediaBytes - (item.data?.length || 0))
      if (item.bin) ws.sendBinary(item.data)
      else ws.sendText(item.data)
      lane.lastDrainAt = Date.now()
      mediaSent += 1
      if (item.bridgeId && lane.mediaBytes <= MEDIA_QUEUE_HIGH_BYTES / 2) {
        const b = bridges.get(item.bridgeId)
        if (b && b.localPaused && !b.remotePaused) {
          b.localPaused = false
          try { b.ws?.socket?.resume?.() } catch {}
        }
      }
      if (lane.highQueue.length > 0) break
    }
    // 大包分片受内核 TCP 发送缓冲区背压控制（≤ 256KB），避免 4MB JS/CSS 把 ping 与高优帧堵死在发送队列尾部导致假心跳超时
    if (lane.bulkQueue.length > 0) {
      const bufferedBytes = Number(ws.socket?.writableLength || 0)
      if (bufferedBytes > BULK_BACKPRESSURE_BYTES) {
        if (!lane.drainTimer) {
          const resume = () => {
            if (lane.drainTimer) {
              clearTimeout(lane.drainTimer)
              lane.drainTimer = null
            }
            lane.lastDrainAt = Date.now()
            scheduleLaneDrain(lane)
          }
          ws.socket?.once?.('drain', resume)
          lane.drainTimer = setTimeout(() => {
            lane.drainTimer = null
            ws.socket?.removeListener?.('drain', resume)
            scheduleLaneDrain(lane)
          }, 80)
          lane.drainTimer.unref?.()
        }
        return
      }
      const item = lane.bulkQueue.shift()
      if (item.bin) ws.sendBinary(item.data)
      else ws.sendText(item.data)
      lane.lastDrainAt = Date.now()
    }
    if (lane.highQueue.length > 0 || lane.mediaQueue.length > 0 || lane.bulkQueue.length > 0) {
      scheduleLaneDrain(lane)
    }
  }

  const resolveOutboundLane = (ws) => {
    if (ws && !ws.closed) {
      const lane = wsToLane.get(ws)
      if (lane && lane.ws === ws) return lane
    }
    // 故障热备：若原泳道瞬断，优先回退到 rt 或任意存活泳道
    for (const pref of ['rt', 'bulk', ...laneNames]) {
      const l = laneMap.get(pref)
      if (l && l.ws && !l.ws.closed) return l
    }
    return null
  }

  const enqueueText = (ws, text, high = true) => {
    const lane = resolveOutboundLane(ws)
    if (!lane) return false
    if (high) lane.highQueue.push({ bin: false, data: text })
    else lane.bulkQueue.push({ bin: false, data: text })
    scheduleLaneDrain(lane)
    return true
  }

  const enqueueBin = (ws, buf, high = true) => {
    const lane = resolveOutboundLane(ws)
    if (!lane) return false
    if (high) lane.highQueue.push({ bin: true, data: buf })
    else lane.bulkQueue.push({ bin: true, data: buf })
    scheduleLaneDrain(lane)
    return true
  }

  const enqueueMediaBin = (ws, buf, bridge) => {
    const lane = resolveOutboundLane(ws)
    if (!lane) return false
    lane.mediaQueue.push({ bin: true, data: buf, bridgeId: bridge?.id || null })
    lane.mediaBytes += buf.length
    if (bridge && !bridge.localPaused && lane.mediaBytes > MEDIA_QUEUE_HIGH_BYTES) {
      bridge.localPaused = true
      try { bridge.ws?.socket?.pause?.() } catch {}
    }
    scheduleLaneDrain(lane)
    return true
  }

  const sendJson = (ws, obj, high = true) => enqueueText(ws, JSON.stringify(obj), high)

  const writeStatus = (overrideState = null) => {
    if (!statusPath) return
    const lanesSummary = {}
    let anyConnected = false
    let anyConnecting = false
    let allReplaced = laneMap.size > 0
    for (const [name, lane] of laneMap.entries()) {
      lanesSummary[name] = lane.state
      if (lane.state === 'connected') anyConnected = true
      if (lane.state === 'connecting' || lane.state === 'reconnecting') anyConnecting = true
      if (lane.state !== 'replaced') allReplaced = false
    }
    const aggState = overrideState
      ?? (stopped
        ? (allReplaced ? 'replaced' : 'stopped')
        : (anyConnected ? 'connected' : (anyConnecting ? 'reconnecting' : 'disconnected')))
    writeJsonAtomicSync(statusPath, {
      pid: process.pid,
      hostId,
      ...(cleanAgentType ? { agentType: cleanAgentType } : {}),
      gatewayUrl: activeGatewayUrl,
      configuredGatewayUrl,
      wssUrl,
      candidateUrls: resolvedCandidateUrls,
      failoverCount,
      lastFailoverAt,
      circuit: circuit.snapshot(resolvedCandidateUrls),
      localPort,
      state: aggState,
      connected: aggState === 'connected',
      lanes: lanesSummary,
      connectedAt,
      lastError,
      authError,
      reconnects,
      updatedAt: new Date().toISOString(),
    })
  }

  const forwardHttpRequest = (ws, { id, method, path, headers: rawHeaders, bodyBuf }) => {
    const headers = { ...(rawHeaders || {}) }
    const clientAcceptsGzip = /\bgzip\b/i.test(String(headers['accept-encoding'] || ''))
    const originalHost = headers['x-forwarded-host'] || headers.host || ''
    delete headers.host
    delete headers['content-length']
    delete headers['transfer-encoding']
    delete headers.connection
    if (originalHost && !headers['x-forwarded-host']) headers['x-forwarded-host'] = originalHost
    if (!headers['x-forwarded-proto']) headers['x-forwarded-proto'] = 'https'
    if (headers.cookie) {
      const cleaned = stripGatewayRoutingCookie(headers.cookie)
      if (cleaned) headers.cookie = cleaned
      else delete headers.cookie
    }

    let reqPath = path || '/'
    if (reqPath === `/${hostId}` || reqPath.startsWith(`/${hostId}/`)) {
      reqPath = reqPath.slice(hostId.length + 1) || '/'
    }

    const req = http.request(
      {
        host: localHost,
        port: localPort,
        agent: localHttpAgent,
        method: method || 'GET',
        path: reqPath,
        headers,
      },
      (res) => {
        const status = res.statusCode || 200
        const outHeaders = sanitizeResponseHeaders(res.headers)
        const streamNow = shouldStreamImmediately(outHeaders)
        const canGzip = isCompressibleResponse(status, outHeaders, clientAcceptsGzip)

        let streaming = false
        let gzipStream = null
        let buffered = []
        let bufferedLen = 0

        const sendRawChunks = (buf) => {
          for (let off = 0; off < buf.length; off += CHUNK_BYTES) {
            const slice = buf.subarray(off, Math.min(off + CHUNK_BYTES, buf.length))
            enqueueBin(ws, encodeBinFrame(BIN_TYPE.RES_CHUNK, { id }, slice), false)
          }
        }

        const startStream = (useGzip) => {
          if (streaming) return
          streaming = true
          if (useGzip) {
            outHeaders['content-encoding'] = 'gzip'
            delete outHeaders['content-length']
            sendJson(ws, { type: 'res-start', id, status, headers: outHeaders }, false)
            gzipStream = createGzip({ level: GZIP_LEVEL })
            gzipStream.on('data', (gzChunk) => {
              sendRawChunks(Buffer.isBuffer(gzChunk) ? gzChunk : Buffer.from(gzChunk))
            })
            gzipStream.on('end', () => {
              sendJson(ws, { type: 'res-end', id }, false)
            })
            gzipStream.on('error', (err) => {
              sendJson(ws, { type: 'res-end', id, error: String(err?.message || err) }, false)
            })
            if (buffered.length > 0) {
              gzipStream.write(Buffer.concat(buffered))
              buffered = []
              bufferedLen = 0
            }
          } else {
            sendJson(ws, { type: 'res-start', id, status, headers: outHeaders }, false)
            if (buffered.length > 0) {
              sendRawChunks(Buffer.concat(buffered))
              buffered = []
              bufferedLen = 0
            }
          }
        }

        if (streamNow) startStream(false)

        res.on('data', (chunk) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          if (streaming) {
            if (gzipStream) gzipStream.write(buf)
            else sendRawChunks(buf)
          } else {
            buffered.push(buf)
            bufferedLen += buf.length
            if (bufferedLen > CHUNK_BYTES) startStream(canGzip)
          }
        })

        res.on('end', () => {
          if (streaming) {
            if (gzipStream) gzipStream.end()
            else sendJson(ws, { type: 'res-end', id }, false)
          } else {
            let total = buffered.length > 0 ? Buffer.concat(buffered) : Buffer.alloc(0)
            if (canGzip && total.length >= GZIP_MIN_BYTES) {
              try {
                const compressed = gzipSync(total, { level: GZIP_LEVEL })
                if (compressed.length < total.length) {
                  total = compressed
                  outHeaders['content-encoding'] = 'gzip'
                  delete outHeaders['content-length']
                }
              } catch {}
            }
            const isSmall = total.length <= HIGH_PRIO_MAX_RES
            enqueueBin(ws, encodeBinFrame(BIN_TYPE.RES, { id, status, headers: outHeaders }, total), isSmall)
          }
        })

        res.on('error', (err) => {
          if (streaming) {
            if (gzipStream) { try { gzipStream.destroy() } catch {} }
            sendJson(ws, { type: 'res-end', id, error: String(err?.message || err) }, false)
          } else {
            const errBuf = Buffer.from(`origin stream error: ${String(err?.message || err)}`)
            enqueueBin(
              ws,
              encodeBinFrame(BIN_TYPE.RES, { id, status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } }, errBuf),
              true,
            )
          }
        })
      },
    )

    req.on('error', (err) => {
      const errBuf = Buffer.from(`origin error: ${String(err?.message || err)}`)
      enqueueBin(
        ws,
        encodeBinFrame(BIN_TYPE.RES, { id, status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } }, errBuf),
        true,
      )
    })
    req.setTimeout(120_000, () => req.destroy(new Error('origin timeout')))
    if (bodyBuf && bodyBuf.length > 0) req.end(bodyBuf)
    else req.end()
  }

  const openLocalWs = async (ws, msg) => {
    const id = msg.id
    if (!id) return
    const hs = msg.headers || {}
    const isMedia = msg.lane === 'media' || isMediaWsPath(msg.path || '/', hs)
    const bridge = { id, ws: null, queue: [], open: false, closed: false, isMedia, localPaused: false, remotePaused: false }
    bridges.set(id, bridge)
    const wsHeaders = {}
    const cleanedCookie = stripGatewayRoutingCookie(hs.cookie)
    if (cleanedCookie) wsHeaders.Cookie = cleanedCookie
    const originalHost = hs['x-forwarded-host'] || hs.host || ''
    if (originalHost) wsHeaders['X-Forwarded-Host'] = originalHost
    wsHeaders['X-Forwarded-Proto'] = hs['x-forwarded-proto'] || 'https'
    if (hs.origin) wsHeaders.Origin = hs.origin
    if (hs['sec-websocket-protocol']) wsHeaders['Sec-WebSocket-Protocol'] = hs['sec-websocket-protocol']
    if (hs['user-agent']) wsHeaders['User-Agent'] = hs['user-agent']
    if (hs['x-dsh-e2e-sid']) wsHeaders['X-DSH-E2E-Sid'] = hs['x-dsh-e2e-sid']

    let pathAndQuery = msg.path || '/'
    if (pathAndQuery === `/${hostId}` || pathAndQuery.startsWith(`/${hostId}/`)) {
      pathAndQuery = pathAndQuery.slice(hostId.length + 1) || '/'
    }
    const localUrl = `ws://${localHost}:${localPort}${pathAndQuery}`

    try {
      const localWs = await connectWebSocket(localUrl, { headers: wsHeaders, timeoutMs: 15_000, proxyUrl: null })
      if (bridge.closed) {
        try { localWs.close(1000, 'closed before open') } catch {}
        return
      }
      bridge.ws = localWs
      bridge.open = true

      localWs.on('message', (payload, isText) => {
        if (bridge.closed) return
        if (isText) {
          sendJson(ws, { type: 'ws-frame', id, bin: false, data: payload.toString('utf8') }, true)
        } else if (isMedia) {
          // 媒体视频帧走独立背压队列，不挤占控制帧与键鼠输入 highQueue
          enqueueMediaBin(ws, encodeBinFrame(BIN_TYPE.WS_BIN, { id }, payload), bridge)
        } else {
          // v2 零 Base64 二进制直传（E2E 控制与 RPC）
          enqueueBin(ws, encodeBinFrame(BIN_TYPE.WS_BIN, { id }, payload), true)
        }
      })

      localWs.on('close', (code, reason) => {
        if (bridge.closed) return
        bridge.closed = true
        bridges.delete(id)
        sendJson(ws, { type: 'ws-close', id, code: code || 1000, reason: String(reason || '') }, true)
      })

      localWs.on('error', (err) => {
        logger.warn?.(`[agent] local ws error ${id}: ${String(err?.message || err)}`)
      })

      // 按顺序冲刷建连期间排队的首帧，彻底避免首帧丢失导致客户端无限重连
      for (const queued of bridge.queue.splice(0)) {
        if (queued.bin) localWs.sendBinary(queued.buf)
        else localWs.sendText(String(queued.data ?? ''))
      }
    } catch (err) {
      bridge.closed = true
      bridges.delete(id)
      const reason = String(err?.message || err)
      logger.warn?.(`[agent] local ws connect failed ${id} (${pathAndQuery}): ${reason}`)
      sendJson(ws, { type: 'ws-close', id, code: 1011, reason: reason.slice(0, 120) }, true)
    }
  }

  const pushWsToBridge = (id, isBin, dataOrBuf) => {
    const bridge = bridges.get(id)
    if (!bridge || bridge.closed) return
    if (!bridge.open || !bridge.ws) {
      if (bridge.queue.length < MAX_WS_QUEUE) {
        bridge.queue.push(isBin ? { bin: true, buf: dataOrBuf } : { bin: false, data: dataOrBuf })
      }
      return
    }
    if (isBin) bridge.ws.sendBinary(dataOrBuf)
    else bridge.ws.sendText(String(dataOrBuf ?? ''))
  }

  const handleTunnelMessage = (lane, ws, payload, isText) => {
    lane.lastPongAt = Date.now()

    // v2 二进制快路径
    if (!isText) {
      const frame = decodeBinFrame(payload)
      if (!frame) return
      const { type, meta, payload: body } = frame
      if (type === BIN_TYPE.REQ && meta?.id) {
        forwardHttpRequest(ws, {
          id: meta.id,
          method: meta.method,
          path: meta.path,
          headers: meta.headers,
          bodyBuf: body.length > 0 ? Buffer.from(body) : null,
        })
        return
      }
      if (type === BIN_TYPE.REQ_CHUNK && meta?.id) {
        const entry = incomingReqs.get(meta.id)
        if (!entry) return
        entry.totalBytes += body.length
        if (entry.totalBytes > MAX_REQ_BODY_BYTES) {
          incomingReqs.delete(meta.id)
          enqueueBin(
            ws,
            encodeBinFrame(BIN_TYPE.RES, { id: meta.id, status: 413, headers: { 'content-type': 'text/plain; charset=utf-8' } }, Buffer.from('payload too large')),
            true,
          )
          return
        }
        entry.chunks.push(Buffer.from(body))
        return
      }
      if (type === BIN_TYPE.WS_BIN && meta?.id) {
        pushWsToBridge(meta.id, true, Buffer.from(body))
        return
      }
      return
    }

    const text = payload.toString('utf8')
    if (text === 'pong') return
    let msg
    try { msg = JSON.parse(text) } catch { return }

    if (msg.type === 'req' && msg.id) {
      const bodyBuf = msg.bodyB64
        ? Buffer.from(msg.bodyB64, 'base64')
        : (msg.body ? Buffer.from(msg.body) : null)
      forwardHttpRequest(ws, {
        id: msg.id,
        method: msg.method,
        path: msg.path,
        headers: msg.headers,
        bodyBuf,
      })
      return
    }

    if (msg.type === 'req-start' && msg.id) {
      incomingReqs.set(msg.id, {
        method: msg.method,
        path: msg.path,
        headers: msg.headers,
        chunks: [],
        totalBytes: 0,
      })
      return
    }

    if (msg.type === 'req-chunk' && msg.id) {
      const entry = incomingReqs.get(msg.id)
      if (!entry) return
      const buf = msg.dataB64 ? Buffer.from(msg.dataB64, 'base64') : Buffer.alloc(0)
      entry.totalBytes += buf.length
      if (entry.totalBytes > MAX_REQ_BODY_BYTES) {
        incomingReqs.delete(msg.id)
        enqueueBin(
          ws,
          encodeBinFrame(BIN_TYPE.RES, { id: msg.id, status: 413, headers: { 'content-type': 'text/plain; charset=utf-8' } }, Buffer.from('payload too large')),
          true,
        )
        return
      }
      entry.chunks.push(buf)
      return
    }

    if (msg.type === 'req-end' && msg.id) {
      const entry = incomingReqs.get(msg.id)
      if (!entry) return
      incomingReqs.delete(msg.id)
      forwardHttpRequest(ws, {
        id: msg.id,
        method: entry.method,
        path: entry.path,
        headers: entry.headers,
        bodyBuf: entry.chunks.length > 0 ? Buffer.concat(entry.chunks) : null,
      })
      return
    }

    if (msg.type === 'ws-open' && msg.id) {
      void openLocalWs(ws, msg)
      return
    }

    if (msg.type === 'ws-frame' && msg.id) {
      if (msg.bin) pushWsToBridge(msg.id, true, Buffer.from(msg.data || '', 'base64'))
      else pushWsToBridge(msg.id, false, msg.data)
      return
    }

    if (msg.type === 'media-backpressure' && msg.id) {
      const bridge = bridges.get(msg.id)
      if (!bridge || bridge.closed) return
      bridge.remotePaused = Boolean(msg.paused)
      if (bridge.remotePaused) {
        try { bridge.ws?.socket?.pause?.() } catch {}
      } else if (!bridge.localPaused) {
        try { bridge.ws?.socket?.resume?.() } catch {}
      }
      return
    }

    if (msg.type === 'ws-close' && msg.id) {
      const bridge = bridges.get(msg.id)
      if (!bridge) return
      bridge.closed = true
      bridges.delete(msg.id)
      if (bridge.ws) {
        try { bridge.ws.close(msg.code || 1000, msg.reason || '') } catch {}
      }
    }
  }

  const cleanupBridges = () => {
    for (const bridge of bridges.values()) {
      bridge.closed = true
      try { bridge.ws?.close(1011, 'tunnel disconnected') } catch {}
    }
    bridges.clear()
    incomingReqs.clear()
    for (const lane of laneMap.values()) clearLaneQueues(lane)
  }

  const hasAnyLiveLane = () => {
    for (const lane of laneMap.values()) {
      if (lane.ws && !lane.ws.closed) return true
    }
    return false
  }

  const clearLaneTimers = (lane) => {
    if (lane.heartbeatTimer) { clearInterval(lane.heartbeatTimer); lane.heartbeatTimer = null }
    if (lane.reconnectTimer) { clearTimeout(lane.reconnectTimer); lane.reconnectTimer = null }
  }

  const scheduleLaneReconnect = (lane, delayMs) => {
    if (stopped) return
    clearLaneTimers(lane)
    reconnects += 1
    lane.state = 'reconnecting'
    writeStatus()
    logger.log?.(`[agent:${lane.name}] reconnecting in ${delayMs}ms (attempt #${reconnects})`)
    lane.reconnectTimer = setTimeout(() => { void connectLane(lane) }, delayMs)
  }

  const connectLane = async (lane) => {
    if (stopped) return
    clearLaneTimers(lane)
    lane.state = lane.attempts === 0 ? 'connecting' : 'reconnecting'
    lane.attempts += 1
    writeStatus()
    const attemptGatewayUrl = pickNextGatewayUrl()
    const attemptWssUrl = toWssAgentUrl(attemptGatewayUrl, hostId)
    if (attemptGatewayUrl !== activeGatewayUrl && !circuit.isOpen(attemptGatewayUrl)) {
      switchActiveGateway(attemptGatewayUrl, `lane:${lane.name}`)
    }
    try {
      currentE2eStrict = readLatestE2eStrict()
      const headers = {
        'X-Agent-Secret': secret,
        'X-Agent-Proto': '2',
        'X-Agent-E2E': currentE2eStrict ? 'strict' : 'optional',
        'X-Agent-Lane': lane.name,
        ...(cleanAgentType ? { 'X-Agent-Type': cleanAgentType } : {}),
        ...(cleanCapabilities.length > 0 ? { 'X-Agent-Capabilities': cleanCapabilities.join(',') } : {}),
      }
      const ws = await connectWebSocket(attemptWssUrl, {
        headers,
        timeoutMs: Math.max(1_000, Number(connectTimeoutMs) || 8_000),
        env: process.env,
      })
      if (stopped) {
        ws.close(1000, 'stopped')
        return
      }
      circuit.recordSuccess(attemptGatewayUrl)
      if (attemptGatewayUrl !== activeGatewayUrl) {
        activeGatewayUrl = attemptGatewayUrl
        wssUrl = attemptWssUrl
      }
      lane.gatewayUrl = attemptGatewayUrl
      lane.ws = ws
      wsToLane.set(ws, lane)
      lane.backoffMs = INITIAL_BACKOFF_MS
      lane.state = 'connected'
      lane.lastPongAt = Date.now()
      lane.lastDrainAt = Date.now()
      lastError = null
      authError = null
      connectedAt = connectedAt || new Date().toISOString()
      writeStatus()
      logger.log?.(`[agent:${lane.name}] connected v2 ${attemptWssUrl} -> ${localHost}:${localPort} (e2e=${currentE2eStrict ? 'strict' : 'optional'})`)

      ws.on('message', (payload, isText) => handleTunnelMessage(lane, ws, payload, isText))
      ws.on('pong', () => { lane.lastPongAt = Date.now() })

      const laneTimeoutMs = lane.name === 'bulk' ? HEARTBEAT_TIMEOUT_BULK_MS : HEARTBEAT_TIMEOUT_RT_MS
      lane.heartbeatTimer = setInterval(() => {
        if (ws.closed) return
        const now = Date.now()
        // bulk 泳道正在大流量上行大文件时，若 TCP 缓冲区近期仍在持续 drain，不误判心跳超时
        const bulkActivelyDraining = lane.name === 'bulk'
          && (lane.bulkQueue.length > 0 || Number(ws.socket?.writableLength || 0) > 0)
          && (now - lane.lastDrainAt < 30_000)
        if (!bulkActivelyDraining && now - lane.lastPongAt > laneTimeoutMs) {
          lastError = `${lane.name}: heartbeat timeout`
          logger.warn?.(`[agent:${lane.name}] heartbeat timeout, reconnecting`)
          ws.close(4001, 'heartbeat timeout')
          return
        }
        const latestStrict = readLatestE2eStrict()
        if (latestStrict !== currentE2eStrict) {
          currentE2eStrict = latestStrict
          sendJson(ws, { type: 'agent-policy', e2eStrict: currentE2eStrict }, true)
        }
        enqueueText(ws, 'ping', true)
      }, HEARTBEAT_INTERVAL_MS)

      ws.on('close', (code, reason) => {
        if (lane.ws === ws) lane.ws = null
        clearLaneTimers(lane)
        clearLaneQueues(lane)
        if (!hasAnyLiveLane()) {
          cleanupBridges()
        }
        if (stopped) {
          lane.state = 'stopped'
          writeStatus('stopped')
          return
        }
        if (code === 4003) {
          // 网关显式告知「该设备密钥已被轮换」：本机手里这把已经作废，只能重新登录/重新配对。
          lane.state = 'reconnecting'
          authError = {
            status: 403,
            reason: 'host_secret_rotated',
            detail: `closed (${code}${reason ? `: ${reason}` : ''})`,
            at: new Date().toISOString(),
          }
          lastError = `${lane.name}: closed (${code}${reason ? `: ${reason}` : ''})`
          logger.warn?.(`[agent:${lane.name}] host secret rotated by gateway, credentials are stale`)
          writeStatus()
        }
        if (code === 4000) {
          lane.state = 'replaced'
          lastError = 'replaced by newer agent'
          logger.log?.(`[agent:${lane.name}] replaced by newer agent instance`)
          // 仅当全部泳道均被新实例接管时彻底退出
          const allReplaced = [...laneMap.values()].every((l) => l.state === 'replaced' || !l.ws)
          if (allReplaced) {
            stopped = true
            for (const other of laneMap.values()) {
              clearLaneTimers(other)
              try { other.ws?.close(1000, 'replaced') } catch {}
              other.ws = null
            }
            writeStatus('replaced')
          } else {
            writeStatus()
          }
          return
        }
        lastError = `${lane.name}: closed (${code}${reason ? `: ${reason}` : ''})`
        if (code === 4001 || code === 1006 || code === 1011 || code === 1012 || code === 1013) {
          circuit.recordFailure(attemptGatewayUrl, lastError, { immediateOpen: code === 4001 || code === 1013 })
        }
        const nextCandidate = pickNextGatewayUrl()
        const switched = nextCandidate !== attemptGatewayUrl && !circuit.isOpen(nextCandidate)
        if (switched) {
          switchActiveGateway(nextCandidate, lastError)
          scheduleLaneReconnect(lane, Math.max(50, Number(failoverDelayMs) || 250))
          return
        }
        const delay = lane.backoffMs
        lane.backoffMs = Math.min(lane.backoffMs * 2, MAX_BACKOFF_MS)
        scheduleLaneReconnect(lane, delay)
      })

      ws.on('error', (err) => {
        lastError = `${lane.name}: ${String(err?.message || err)}`
        logger.error?.(`[agent:${lane.name}] ws error: ${lastError}`)
      })
    } catch (err) {
      lastError = `${lane.name}: ${String(err?.message || err)}`
      logger.error?.(`[agent:${lane.name}] connect failed (${attemptGatewayUrl}): ${lastError}`)
      if (stopped) return
      const authStatus = /\b403\b/u.test(lastError) ? 403 : (/\b401\b/u.test(lastError) ? 401 : 0)
      const isAuthRejected = authStatus !== 0
      if (isAuthRejected) {
        authError = {
          status: authStatus,
          reason: authStatus === 401 ? 'agent_secret_required' : 'agent_auth_rejected',
          detail: lastError,
          at: new Date().toISOString(),
        }
        writeStatus()
        const delay = 30_000
        lane.backoffMs = Math.min(lane.backoffMs * 2, MAX_BACKOFF_MS)
        scheduleLaneReconnect(lane, delay)
        return
      }
      const tripResult = circuit.recordFailure(attemptGatewayUrl, lastError, { immediateOpen: isImmediateTripError(err) })
      const nextCandidate = pickNextGatewayUrl()
      const switched = nextCandidate !== attemptGatewayUrl && !circuit.isOpen(nextCandidate)
      if (switched) {
        switchActiveGateway(nextCandidate, tripResult.opened ? 'circuit_open' : 'failover')
        writeStatus()
        scheduleLaneReconnect(lane, Math.max(50, Number(failoverDelayMs) || 250))
        return
      }
      const delay = lane.backoffMs
      lane.backoffMs = Math.min(lane.backoffMs * 2, MAX_BACKOFF_MS)
      scheduleLaneReconnect(lane, delay)
    }
  }

  for (const name of laneNames) {
    laneMap.set(name, {
      name,
      ws: null,
      state: 'idle',
      attempts: 0,
      backoffMs: INITIAL_BACKOFF_MS,
      lastPongAt: 0,
      lastDrainAt: 0,
      heartbeatTimer: null,
      reconnectTimer: null,
      drainTimer: null,
      highQueue: [],
      mediaQueue: [],
      mediaBytes: 0,
      bulkQueue: [],
      draining: false,
    })
  }

  return {
    start() {
      stopped = false
      if (lanDirect && !lanStartPromise) {
        lanStartPromise = startLanDirectServer({
          localHost,
          localPort,
          listenPort: Number.isInteger(lanPort) && lanPort >= 0 ? lanPort : 0,
          hostId,
          logger,
        }).then((srv) => {
          if (stopped) {
            void srv.close()
            return
          }
          lanServer = srv
          lanReporter = startLanDirectReporter({
            gatewayUrl: activeGatewayUrl,
            getGatewayUrl: () => activeGatewayUrl,
            hostId,
            secret,
            lanPort: srv.port,
            localHost,
            localPort,
            logger,
          })
        }).catch((err) => {
          logger.warn?.(`[agent:lan] disabled: ${String(err?.message || err)}`)
        })
      }
      for (const lane of laneMap.values()) {
        void connectLane(lane)
      }
      if (process.env.DSH_REMOTE_WEBRTC !== '0' && gatewayUrl && hostId && secret) {
        import('./webrtc-peer.mjs').then(({ startHostWebRtcResponder }) => {
          if (stopped) return
          webrtcResponder = startHostWebRtcResponder({
            baseUrl: activeGatewayUrl,
            getBaseUrl: () => activeGatewayUrl,
            hostId,
            agentSecret: secret,
            onChannelOpen: (cid) => logger.info?.(`[agent:webrtc] DataChannel open cid=${cid}`),
          })
        }).catch((err) => {
          logger.warn?.(`[agent:webrtc] disabled: ${String(err?.message || err)}`)
        })
      }
    },
    stop() {
      stopped = true
      void webrtcResponder?.stop?.()
      webrtcResponder = null
      lanReporter?.stop?.()
      lanReporter = null
      if (lanServer) {
        void lanServer.close()
        lanServer = null
      }
      lanStartPromise = null
      for (const lane of laneMap.values()) {
        clearLaneTimers(lane)
        clearLaneQueues(lane)
        try { lane.ws?.close(1000, 'shutdown') } catch {}
        lane.ws = null
        lane.state = 'stopped'
      }
      cleanupBridges()
      try { localHttpAgent.destroy() } catch {}
      writeStatus('stopped')
    },
  }
}

// 仅直接作为独立进程执行时启动 CLI
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const [rawHome, rawPort] = process.argv.slice(2)
  const HOME = (rawHome || process.env.DSH_REMOTE_HOME || '').replace(/^"|"$/g, '')
  const LOCAL_PORT = Number(rawPort || process.env.DSH_REMOTE_LOCAL_PORT || 44691)

  let identity = {}
  if (HOME) {
    try {
      identity = JSON.parse(readFileSync(join(HOME, 'state', 'gateway-identity.json'), 'utf8'))
    } catch {}
  }

  const gatewayUrl = (process.env.DSH_GATEWAY_URL || identity.gatewayUrl || '').trim()
  const hostId = (process.env.DSH_GATEWAY_HOST_ID || identity.hostId || '').trim()
  const secret = (process.env.DSH_GATEWAY_SECRET || identity.secret || '').trim()
  const statusPath = HOME ? join(HOME, 'state', 'gateway-agent-status.json') : null
  const configPath = HOME ? join(HOME, 'config.json') : null
  let e2eStrict = process.env.DSH_REMOTE_E2E_STRICT === '1' || process.env.DSH_REMOTE_E2E_STRICT === 'true'
  if (configPath) {
    try {
      const cfg = JSON.parse(readFileSync(configPath, 'utf8'))
      if (typeof cfg?.e2e?.strict === 'boolean') e2eStrict = cfg.e2e.strict
    } catch {}
  }

  if (!gatewayUrl || !hostId || !secret) {
    console.error('usage: gateway-agent.mjs <home> [localPort] (missing gateway-identity.json)')
    process.exit(2)
  }

  const agent = createGatewayAgent({ gatewayUrl, hostId, secret, localPort: LOCAL_PORT, e2eStrict, configPath, statusPath })
  process.on('SIGTERM', () => { agent.stop(); process.exit(0) })
  process.on('SIGINT', () => { agent.stop(); process.exit(0) })
  agent.start()
}
