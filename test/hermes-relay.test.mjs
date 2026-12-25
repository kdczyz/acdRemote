import assert from 'node:assert/strict'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import {
  createHash,
  createHmac,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  pbkdf2Sync,
  randomBytes,
} from 'node:crypto'
import { chmodSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'

import { AcdRemoteRuntime } from '../src/runtime.mjs'
import { createConsoleServer } from '../src/console-server.mjs'
import {
  FRAME_CLOSE,
  FRAME_CONTROL,
  FRAME_DATA,
  FrameDecoder,
  deriveKeys,
  encodeLengthPrefixed,
  frameAadExtra,
  openFrame,
  sealFrame,
} from '../src/core/crypto.mjs'
import {
  hermesHomeHash,
  parseHermesConfigSections,
  verifyHermesPassword,
  writeHermesBasicAuthConfig,
} from '../src/core/hermes-bridge.mjs'
import { acceptUpgrade, connectWebSocket } from '../src/core/ws.mjs'
import { b64u, unb64u } from '../src/core/util.mjs'

function makeShortTmpDir(prefix = 'acd-hm-') {
  const base = process.platform !== 'win32' && existsSync('/tmp') ? '/tmp' : os.tmpdir()
  const raw = mkdtempSync(path.join(base, prefix))
  if (process.platform !== 'win32') {
    try { chmodSync(raw, 0o700) } catch {}
  }
  return realpathSync(raw)
}

function makeClientKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  return {
    privateKey,
    spki: b64u(publicKey.export({ format: 'der', type: 'spki' })),
  }
}

async function bindE2ePasswordSession(proxyBase, connectPassword) {
  const hs = await (await fetch(`${proxyBase}/__dsh/handshake`)).json()
  const kp = makeClientKeyPair()
  const pwKey = pbkdf2Sync(
    Buffer.from(connectPassword, 'utf8'),
    Buffer.from(hs.pwKdf.salt, 'utf8'),
    hs.pwKdf.iterations,
    32,
    'sha256',
  )
  const proof = createHmac('sha256', pwKey)
    .update('dsh-remote/v2/bind-pw').update('\0')
    .update(hs.tunnelId).update('\0')
    .update(hs.kid).update('\0')
    .update(hs.spk).update('\0')
    .update(kp.spki).update('\0')
    .update(unb64u(hs.nonce))
    .digest()

  const bindRes = await fetch(`${proxyBase}/__dsh/bind`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: proxyBase },
    body: JSON.stringify({
      v: 2,
      auth: 'password',
      kid: hs.kid,
      cpk: kp.spki,
      nonce: hs.nonce,
      tunnelId: hs.tunnelId,
      proof: b64u(proof),
    }),
  })
  assert.equal(bindRes.status, 200)
  const bindData = await bindRes.json()
  const sidBytes = unb64u(bindData.sid)
  const shared = diffieHellman({
    privateKey: kp.privateKey,
    publicKey: createPublicKey({ key: unb64u(hs.spk), format: 'der', type: 'spki' }),
  })
  const keys = deriveKeys({
    secret: shared,
    salt: unb64u(hs.nonce),
    kid: hs.kid,
    spk: hs.spk,
    cpk: kp.spki,
    sessionId: sidBytes,
    tunnelId: hs.tunnelId,
  })

  let c2sSeq = 0

  async function e2eRequest(method, targetPath, { headers = {}, body = null } = {}) {
    const env = {
      v: 1,
      m: method.toUpperCase(),
      p: targetPath,
      h: headers,
      ...(body !== null
        ? { b: Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8').toString('base64url') }
        : {}),
    }
    const sealed = sealFrame({
      key: keys.c2s,
      sid: sidBytes,
      seq: c2sSeq++,
      type: FRAME_DATA,
      plaintext: Buffer.from(JSON.stringify(env), 'utf8'),
      aadExtra: frameAadExtra('c2s', hs.tunnelId),
    })
    const res = await fetch(`${proxyBase}/__dsh/e2e`, {
      method: 'POST',
      headers: {
        'content-type': 'application/octet-stream',
        'x-dsh-e2e-sid': bindData.sid,
        origin: proxyBase,
      },
      body: encodeLengthPrefixed(sealed),
    })
    assert.equal(res.status, 200)
    const dec = new FrameDecoder({ maxFrameBytes: 16 * 1024 * 1024 })
    let meta = null
    const chunks = []
    for (const f of dec.push(Buffer.from(await res.arrayBuffer()))) {
      const opened = openFrame({
        key: keys.s2c,
        sid: sidBytes,
        frame: f,
        aadExtra: frameAadExtra('s2c', hs.tunnelId),
      })
      if (opened.type === FRAME_CONTROL) meta = JSON.parse(opened.plaintext.toString('utf8'))
      else if (opened.type === FRAME_DATA) chunks.push(opened.plaintext)
      else if (opened.type === FRAME_CLOSE) break
    }
    const rawText = Buffer.concat(chunks).toString('utf8')
    let json = null
    try { json = JSON.parse(rawText) } catch {}
    return { status: meta?.s ?? 0, headers: meta?.h ?? {}, text: rawText, json }
  }

  async function openE2eWs(targetPath, initHeaders = {}) {
    const wsUrl = proxyBase.replace(/^http/, 'ws') + '/__dsh/ws'
    const ws = await connectWebSocket(wsUrl, {
      headers: {
        'X-DSH-E2E-Sid': bindData.sid,
        Cookie: `dshr_sid=${bindData.sid}`,
        Origin: proxyBase,
      },
    })
    const wsDecoder = new FrameDecoder({ maxFrameBytes: 16 * 1024 * 1024 })
    const inbox = []
    let waiter = null

    ws.on('message', (payload, isText) => {
      if (isText) return
      for (const f of wsDecoder.push(payload)) {
        const opened = openFrame({
          key: keys.s2c,
          sid: sidBytes,
          frame: f,
          aadExtra: frameAadExtra('s2c', hs.tunnelId),
        })
        if (opened.type === FRAME_CONTROL) {
          inbox.push({ kind: 'control', data: JSON.parse(opened.plaintext.toString('utf8')) })
        } else if (opened.type === FRAME_DATA) {
          const opcode = opened.plaintext[0]
          const inner = opened.plaintext.subarray(1)
          inbox.push({ kind: 'data', opcode, text: inner.toString('utf8'), raw: inner })
        }
        if (waiter) {
          const fn = waiter
          waiter = null
          fn()
        }
      }
    })
    ws.on('close', (code, reason) => {
      inbox.push({ kind: 'ws_close', code, reason: String(reason || '') })
      if (waiter) {
        const fn = waiter
        waiter = null
        fn()
      }
    })

    const sendEncryptedFrame = (type, buf) => {
      const frame = sealFrame({
        key: keys.c2s,
        sid: sidBytes,
        seq: c2sSeq++,
        type,
        plaintext: buf,
        aadExtra: frameAadExtra('c2s', hs.tunnelId),
      })
      ws.sendBinary(encodeLengthPrefixed(frame))
    }

    sendEncryptedFrame(FRAME_CONTROL, Buffer.from(JSON.stringify({
      t: 'init',
      p: targetPath,
      h: initHeaders,
      z: 'none',
    }), 'utf8'))

    return {
      ws,
      sendText(str) {
        sendEncryptedFrame(FRAME_DATA, Buffer.concat([Buffer.from([0x01]), Buffer.from(str, 'utf8')]))
      },
      async nextEvent(timeoutMs = 5_000) {
        if (inbox.length > 0) return inbox.shift()
        await new Promise((resolve, reject) => {
          const t = setTimeout(() => reject(new Error('timeout waiting for E2EE WS event')), timeoutMs)
          waiter = () => {
            clearTimeout(t)
            resolve()
          }
        })
        return inbox.shift()
      },
      close() {
        try { ws.close(1000, 'done') } catch {}
      },
    }
  }

  return { sid: bindData.sid, tunnelId: hs.tunnelId, e2eRequest, openE2eWs }
}

async function startMockLocalHermes(hermesHome) {
  const instanceId = `inst-${randomBytes(6).toString('hex')}`
  const issuedTickets = new Map()
  const observedRequests = []
  const openSockets = new Set()

  const httpServer = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    observedRequests.push({
      method: req.method,
      url: req.url,
      hasOrigin: 'origin' in req.headers,
      hasAuth: 'authorization' in req.headers,
      hasCookie: 'cookie' in req.headers,
      hasTicket: Boolean(req.headers['x-hermes-gateway-ticket']),
    })

    if (url.pathname === '/api/status') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ status: 'ok', version: '1.1.1', code_sha: '4f19896848cf' }))
      return
    }

    if ('origin' in req.headers) {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ detail: 'Origin header forbidden on native-http' }))
      return
    }
    const ticket = String(req.headers['x-hermes-gateway-ticket'] || '')
    const grant = issuedTickets.get(ticket)
    issuedTickets.delete(ticket)
    if (!grant || grant.purpose !== 'native-http') {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ detail: 'Invalid or missing X-Hermes-Gateway-Ticket' }))
      return
    }

    if (url.pathname === '/api/sessions' && url.searchParams.get('profile') === 'current') {
      res.writeHead(403, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ detail: 'profile_scope_mismatch' }))
      return
    }

    if (url.pathname === '/api/profiles/sessions') {
      if (url.searchParams.get('profile') !== 'default') {
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ detail: 'profile_scope_mismatch' }))
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ sessions: [{ id: 'local-chat-1', title: 'Bot Chat', profile: 'default' }], total: 1 }))
      return
    }

    if (url.pathname === '/api/profiles/projects/tree') {
      if (url.searchParams.get('profile') !== 'default') {
        res.writeHead(403, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ detail: 'profile_scope_mismatch' }))
        return
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ projects: [{ id: 'proj-1', label: 'Demo', path: '/tmp/demo' }] }))
      return
    }

    if (url.pathname === '/api/profiles') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ profiles: [{ name: 'default', active: true }] }))
      return
    }

    if (url.pathname === '/api/sessions') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ sessions: [{ id: 'local-chat-1', title: 'Bot Chat' }] }))
      return
    }

    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'not_found' }))
  })

  httpServer.on('connection', (s) => {
    openSockets.add(s)
    s.on('close', () => openSockets.delete(s))
  })

  httpServer.on('upgrade', (req, socket, head) => {
    openSockets.add(socket)
    socket.on('close', () => openSockets.delete(socket))
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    if (url.pathname !== '/api/ws' || 'origin' in req.headers) {
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n')
      return
    }
    const protos = String(req.headers['sec-websocket-protocol'] || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    const ticketProto = protos.find((p) => p.startsWith('hermes-gateway-ticket.'))
    const ticket = ticketProto ? ticketProto.slice('hermes-gateway-ticket.'.length) : ''
    const grant = issuedTickets.get(ticket)
    issuedTickets.delete(ticket)
    if (!protos.includes('hermes-gateway-v1') || !grant || grant.purpose !== 'interactive') {
      socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n')
      return
    }
    const ws = acceptUpgrade(req, socket, head)
    if (!ws) return
    ws.on('message', (payload, isText) => {
      if (!isText) return
      const msg = JSON.parse(payload.toString('utf8'))
      if (msg.method === 'profiles.list') {
        ws.sendText(JSON.stringify({
          jsonrpc: '2.0',
          id: msg.id,
          result: { profiles: [{ id: 'default', display_name: 'Hermes' }] },
        }))
      } else {
        ws.sendText(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { echoed: msg } }))
      }
    })
  })

  await new Promise((resolve) => httpServer.listen(0, '127.0.0.1', resolve))
  const httpPort = httpServer.address().port
  const apiOrigin = `http://127.0.0.1:${httpPort}`

  const sockPath = process.platform === 'win32'
    ? `\\\\.\\pipe\\hermes-gateway-${hermesHomeHash(hermesHome, 'win32')}`
    : path.join(hermesHome, 'gateway.sock')

  const controlServer = net.createServer((conn) => {
    openSockets.add(conn)
    conn.on('close', () => openSockets.delete(conn))
    let buf = ''
    conn.on('data', (chunk) => {
      buf += chunk.toString('utf8')
      if (!buf.includes('\n')) return
      const line = buf.split('\n')[0].trim()
      buf = ''
      let req
      try { req = JSON.parse(line) } catch {
        conn.end(JSON.stringify({ ok: false, protocol: 1, error: 'JSONDecodeError: invalid' }) + '\n')
        return
      }
      if (req.verb === 'resolve-profile') {
        conn.end(JSON.stringify({
          ok: true,
          protocol: 1,
          id: req.id,
          result: {
            resolve_protocol: 1,
            state: 'ready',
            reason_code: null,
            detail: null,
            attachable: true,
            update_fenced: false,
            control: 'self',
            message: null,
            install_code_sha: '4f19896848cf',
            endpoint: {
              profile_id: hermesHome,
              instance_id: instanceId,
              authority_epoch: 1,
              runtime_protocol: 1,
              api_origin: apiOrigin,
              supervisor: 'none',
              capabilities: ['session-authority-v1', 'sessions-v1'],
              control_home: null,
              code_sha: '4f19896848cf',
              ws_url: `ws://127.0.0.1:${httpPort}/api/ws`,
              ws_protocol: 'hermes-gateway-v1',
              ticket_protocol_prefix: 'hermes-gateway-ticket.',
            },
          },
        }) + '\n')
        return
      }
      if (req.verb === 'session-ticket') {
        const { profile_id: profileId, instance_id: gotInst, purpose } = req.params || {}
        if (gotInst !== instanceId) {
          conn.end(JSON.stringify({ ok: false, protocol: 1, id: req.id, error: 'PermissionError: stale runtime instance' }) + '\n')
          return
        }
        const ticket = randomBytes(18).toString('base64url')
        issuedTickets.set(ticket, { purpose, profileId })
        conn.end(JSON.stringify({
          ok: true,
          protocol: 1,
          id: req.id,
          result: {
            ticket,
            expires_in_seconds: 30,
            instance_id: instanceId,
            profile_id: profileId,
            runtime_protocol: 1,
          },
        }) + '\n')
        return
      }
      conn.end(JSON.stringify({ ok: false, protocol: 1, id: req.id, error: `unknown verb: '${req.verb}'` }) + '\n')
    })
  })

  await new Promise((resolve) => controlServer.listen(sockPath, resolve))
  if (process.platform !== 'win32') {
    chmodSync(sockPath, 0o600)
  }

  writeFileSync(
    path.join(hermesHome, 'gateway_state.json'),
    JSON.stringify({ gateway_state: 'running', code_version: '1.1.1' }),
    'utf8',
  )

  return {
    apiOrigin,
    httpPort,
    observedRequests,
    async close() {
      for (const s of openSockets) {
        try { s.destroy() } catch {}
      }
      httpServer.closeAllConnections?.()
      await new Promise((r) => controlServer.close(() => r()))
      await new Promise((r) => httpServer.close(() => r()))
    },
  }
}

test('Hermes scrypt password hash helper preserves existing YAML and never writes plaintext', () => {
  const dir = makeShortTmpDir('acd-hm-yaml-')
  try {
    const cfgFile = path.join(dir, 'config.yaml')
    writeFileSync(cfgFile, [
      'model: claude-sonnet-4-5',
      'webapp:',
      '  enabled: false',
      '  port: 9120',
      '',
    ].join('\n'), 'utf8')

    writeHermesBasicAuthConfig({ hermesHome: dir, username: 'quayuser', password: 'MyHermesSecret!2026' })
    const raw = readFileSync(cfgFile, 'utf8')
    assert.ok(!raw.includes('MyHermesSecret!2026'), 'plaintext password must never be stored on disk')
    assert.ok(raw.includes('model: claude-sonnet-4-5'), 'unrelated YAML keys must be preserved')
    const parsed = parseHermesConfigSections(raw)
    assert.equal(parsed.basicAuth.username, 'quayuser')
    assert.ok(parsed.basicAuth.password_hash.startsWith('scrypt$16384$8$1$'))
    assert.equal(verifyHermesPassword('MyHermesSecret!2026', parsed.basicAuth.password_hash), true)
    assert.equal(verifyHermesPassword('WrongPassword', parsed.basicAuth.password_hash), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('Hermes relay enforces E2EE v2 encryption AND Hermes username/password auth for HTTP & WS', async () => {
  const acdHome = makeShortTmpDir('acd-home-')
  const hermesHome = makeShortTmpDir('hm-home-')
  const mockHermes = await startMockLocalHermes(hermesHome)

  const runtime = new AcdRemoteRuntime({ homeDir: acdHome, localPort: 0, lanPort: 0 })
  await runtime.updateSettings({ hermesHome })
  runtime.setConnectPassword('e2ee-tunnel-pass-123')
  const consoleSrv = createConsoleServer({ runtime, port: 0 })
  const boundConsole = await consoleSrv.listen(0)

  try {
    // 1. 通过本地控制台配置 Hermes 账号密码（模拟用户设置供手机端 Quay 验证的 Hermes 凭据）
    const setAuthRes = await fetch(`${boundConsole.bareUrl}/api/security/hermes-auth`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-acd-token': consoleSrv.token },
      body: JSON.stringify({ username: 'quayadmin', password: 'Hermes-Login-9876!' }),
    })
    assert.equal(setAuthRes.status, 200)
    const setAuthJson = await setAuthRes.json()
    assert.equal(setAuthJson.ok, true)
    assert.equal(setAuthJson.status.agents.hermes.authConfigured, true)
    assert.equal(setAuthJson.status.agents.hermes.username, 'quayadmin')
    assert.ok(!JSON.stringify(setAuthJson).includes('Hermes-Login-9876!'))

    await runtime.start()
    const proxyBase = `http://127.0.0.1:${runtime.boundLocalPort}`

    // 2. 严格零知识加密校验：一切未走 E2EE 的明文 /__agent/hermes/* 请求一律 403 拦截
    const plainStatus = await fetch(`${proxyBase}/__agent/hermes/api/status`)
    assert.equal(plainStatus.status, 403)
    const plainLogin = await fetch(`${proxyBase}/__agent/hermes/auth/password-login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ provider: 'basic', username: 'quayadmin', password: 'Hermes-Login-9876!' }),
    })
    assert.equal(plainLogin.status, 403)

    // 3. 建立外层 E2EE v2 密文会话
    const e2e = await bindE2ePasswordSession(proxyBase, 'e2ee-tunnel-pass-123')

    // 4. 在 E2EE 通道内读取宿主机能力快照，确认 Hermes 在线且要求 basic 账号密码认证
    const capRes = await e2e.e2eRequest('GET', '/__agent/capabilities')
    assert.equal(capRes.status, 200)
    assert.equal(capRes.json.hermes.available, true)
    assert.equal(capRes.json.hermes.running, true)
    assert.equal(capRes.json.hermes.transportMode, 'CONTROL_SOCKET')
    assert.equal(capRes.json.hermes.authMode, 'basic')
    assert.equal(capRes.json.hermes.authConfigured, true)
    assert.equal(capRes.json.hermes.username, 'quayadmin')

    // 5. 即使外层 E2EE 已建连，未携带 Hermes 账号密码凭证时访问 Hermes API / WS 必须被 401 / 4401 拒绝
    const unauthProfiles = await e2e.e2eRequest('GET', '/__agent/hermes/api/profiles')
    assert.equal(unauthProfiles.status, 401)
    assert.equal(unauthProfiles.json.error, 'hermes_auth_required')

    const unauthWs = await e2e.openE2eWs('/__agent/hermes/api/ws')
    const unauthWsEv = await unauthWs.nextEvent()
    assert.equal(unauthWsEv.kind, 'control')
    assert.equal(unauthWsEv.data.code, 4401)
    unauthWs.close()

    // 6. 错误的 Hermes 用户名或密码返回 401
    const badLogin = await e2e.e2eRequest('POST', '/__agent/hermes/auth/password-login', {
      headers: { 'content-type': 'application/json' },
      body: { provider: 'basic', username: 'quayadmin', password: 'wrong-password' },
    })
    assert.equal(badLogin.status, 401)

    // 7. 正确的 Hermes 账号密码登录（直接 POST /auth/password-login 签发 Bearer Token）
    const okLogin = await e2e.e2eRequest('POST', '/__agent/hermes/auth/password-login', {
      headers: { 'content-type': 'application/json' },
      body: { provider: 'basic', username: 'quayadmin', password: 'Hermes-Login-9876!' },
    })
    assert.equal(okLogin.status, 200)
    assert.equal(okLogin.json.ok, true)
    assert.equal(okLogin.json.provider, 'basic')
    assert.equal(okLogin.json.user_id, 'quayadmin')
    assert.ok(okLogin.json.access_token)

    const bearerHeaders = { authorization: `Bearer ${okLogin.json.access_token}` }
    const meRes = await e2e.e2eRequest('GET', '/__agent/hermes/api/auth/me', { headers: bearerHeaders })
    assert.equal(meRes.status, 200)
    assert.equal(meRes.json.user_id, 'quayadmin')

    const profilesRes = await e2e.e2eRequest('GET', '/__agent/hermes/api/profiles', { headers: bearerHeaders })
    assert.equal(profilesRes.status, 200)
    assert.equal(profilesRes.json.profiles[0].name, 'default')

    // 验证宿主机侧使用一次性 X-Hermes-Gateway-Ticket 转发，且绝不泄露客户端 Authorization/Origin/Cookie
    const lastUp = mockHermes.observedRequests.at(-1)
    assert.equal(lastUp.hasTicket, true)
    assert.equal(lastUp.hasOrigin, false)
    assert.equal(lastUp.hasAuth, false)

    // 8. 签发单次 WebSocket 升级票据并通过加密 /__dsh/ws -> /__agent/hermes/api/ws 进行双向 JSON-RPC 通信
    const wsTicketRes = await e2e.e2eRequest('POST', '/__agent/hermes/api/auth/ws-ticket', { headers: bearerHeaders })
    assert.equal(wsTicketRes.status, 200)
    assert.ok(wsTicketRes.json.ticket)

    const hermesWs = await e2e.openE2eWs(`/__agent/hermes/api/ws?ticket=${encodeURIComponent(wsTicketRes.json.ticket)}`)
    hermesWs.sendText(JSON.stringify({ jsonrpc: '2.0', id: 42, method: 'profiles.list', params: {} }))
    const rpcReply = await hermesWs.nextEvent()
    assert.equal(rpcReply.kind, 'data')
    const rpcJson = JSON.parse(rpcReply.text)
    assert.equal(rpcJson.id, 42)
    assert.equal(rpcJson.result.profiles[0].display_name, 'Hermes')
    hermesWs.close()

    // 单次 WS 票据不可重放
    const replayWs = await e2e.openE2eWs(`/__agent/hermes/api/ws?ticket=${encodeURIComponent(wsTicketRes.json.ticket)}`)
    const replayEv = await replayWs.nextEvent()
    assert.equal(replayEv.kind, 'control')
    assert.equal(replayEv.data.code, 4401)
    replayWs.close()

    // 9. RFC 8252 Native App PKCE + 账号密码认证 + 刷新与登出吊销
    const verifier = randomBytes(32).toString('base64url')
    const challenge = createHash('sha256').update(verifier, 'ascii').digest('base64url')
    const authzRes = await e2e.e2eRequest(
      'GET',
      `/__agent/hermes/auth/native/authorize?provider=basic&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256&redirect_uri=${encodeURIComponent('http://127.0.0.1:54321/cb')}&state=st123`,
    )
    assert.equal(authzRes.status, 302)
    const broker = authzRes.headers['x-hermes-pkce-broker']
    assert.ok(broker)

    const pkcePwRes = await e2e.e2eRequest('POST', '/__agent/hermes/auth/password-login', {
      headers: { 'content-type': 'application/json', 'x-hermes-pkce-broker': broker },
      body: { provider: 'basic', username: 'quayadmin', password: 'Hermes-Login-9876!' },
    })
    assert.equal(pkcePwRes.status, 200)
    const cbUrl = new URL(pkcePwRes.json.next)
    assert.equal(cbUrl.searchParams.get('state'), 'st123')
    const gwCode = cbUrl.searchParams.get('code')
    assert.ok(gwCode)

    const tokRes = await e2e.e2eRequest('POST', '/__agent/hermes/auth/native/token', {
      headers: { 'content-type': 'application/json' },
      body: { code: gwCode, code_verifier: verifier },
    })
    assert.equal(tokRes.status, 200)
    assert.deepEqual(
      Object.keys(tokRes.json).sort(),
      ['access_token', 'expires_at', 'provider', 'refresh_token', 'token_type', 'user_id'],
    )
    const loginId = tokRes.headers['x-hermes-login-id']
    assert.ok(loginId)

    const refreshRes = await e2e.e2eRequest('POST', '/__agent/hermes/auth/native/refresh', {
      headers: { 'content-type': 'application/json' },
      body: { refresh_token: tokRes.json.refresh_token, provider: 'basic' },
    })
    assert.equal(refreshRes.status, 200)
    assert.ok(refreshRes.json.access_token)

    await e2e.e2eRequest('POST', '/__agent/hermes/auth/native/logout', {
      headers: { 'content-type': 'application/json' },
      body: { login_id: loginId, token: refreshRes.json.refresh_token, access_token: refreshRes.json.access_token },
    })
    const afterLogout = await e2e.e2eRequest('GET', '/__agent/hermes/api/auth/me', {
      headers: { authorization: `Bearer ${refreshRes.json.access_token}` },
    })
    assert.equal(afterLogout.status, 401)

    // 10. HTTP Basic 账号密码头认证 + ?profile=current / profile=all / 缺失 profile 规范化兼容
    const basicCred = Buffer.from('quayadmin:Hermes-Login-9876!', 'utf8').toString('base64')
    const sessionsRes = await e2e.e2eRequest('GET', '/__agent/hermes/api/sessions?profile=current', {
      headers: { authorization: `Basic ${basicCred}` },
    })
    assert.equal(sessionsRes.status, 200)
    assert.equal(sessionsRes.json.sessions[0].id, 'local-chat-1')

    const profileSessionsRes = await e2e.e2eRequest('GET', '/__agent/hermes/api/profiles/sessions?archived=include&limit=500&offset=0&profile=all&order=recent', {
      headers: bearerHeaders,
    })
    assert.equal(profileSessionsRes.status, 200)
    assert.equal(profileSessionsRes.json.sessions[0].id, 'local-chat-1')

    const projectsTreeRes = await e2e.e2eRequest('GET', '/__agent/hermes/api/profiles/projects/tree?session_limit=2000', {
      headers: bearerHeaders,
    })
    assert.equal(projectsTreeRes.status, 200)
    assert.equal(projectsTreeRes.json.projects[0].id, 'proj-1')

    // 11. 修改 Hermes 密码后，旧会话令牌立即失效
    await runtime.setHermesAuth({ username: 'quayadmin', password: 'New-Hermes-Password-2027!' })
    const staleTokenCheck = await e2e.e2eRequest('GET', '/__agent/hermes/api/profiles', { headers: bearerHeaders })
    assert.equal(staleTokenCheck.status, 401)
  } finally {
    await runtime.stop()
    await consoleSrv.close()
    await mockHermes.close()
    rmSync(acdHome, { recursive: true, force: true })
    rmSync(hermesHome, { recursive: true, force: true })
  }
})
