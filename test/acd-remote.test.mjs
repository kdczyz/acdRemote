import assert from 'node:assert/strict'
import http from 'node:http'
import { test } from 'node:test'
import { createHmac, createPublicKey, diffieHellman, generateKeyPairSync, pbkdf2Sync } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import { AcdRemoteRuntime } from '../src/runtime.mjs'
import { createConsoleServer } from '../src/console-server.mjs'
import { configureManualRelay, loadIdentity, publicIdentityView } from '../src/auth.mjs'
import {
  FRAME_CLOSE,
  FRAME_CONTROL,
  FRAME_DATA,
  FrameDecoder,
  deriveKeys,
  derivePasswordKey,
  encodeLengthPrefixed,
  frameAadExtra,
  openFrame,
  sealFrame,
} from '../src/core/crypto.mjs'
import { b64u, unb64u } from '../src/core/util.mjs'

function makeTmpDir(prefix = 'acd-remote-test-') {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

function makeClientKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  return {
    privateKey,
    spki: b64u(publicKey.export({ format: 'der', type: 'spki' })),
  }
}

test('publicIdentityView masks secrets and persists manual relay config', () => {
  const home = makeTmpDir()
  try {
    configureManualRelay({
      homeDir: home,
      gatewayUrl: 'https://relay.example.dev/',
      hostId: 'alice/remote1',
      secret: 'super-secret-agent-token-123456',
      accountTicketSecret: 'super-secret-ticket-key',
      deviceName: 'TestBox',
    })
    const loaded = loadIdentity(home)
    assert.equal(loaded.hostId, 'alice/remote1')
    assert.equal(loaded.gatewayUrl, 'https://relay.example.dev')
    const view = publicIdentityView(loaded)
    assert.equal(view.loggedIn, true)
    assert.equal(view.hasTicketSecret, true)
    assert.equal(view.isOfficialRelay, false)
    assert.ok(!JSON.stringify(view).includes('super-secret-agent-token'))
    assert.ok(!JSON.stringify(view).includes('super-secret-ticket-key'))
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('console server enforces loopback Host/Origin, auth token, and serves unified runtime API', async () => {
  const home = makeTmpDir()
  const runtime = new AcdRemoteRuntime({ homeDir: home, localPort: 0, lanPort: 0 })
  const consoleSrv = createConsoleServer({ runtime, port: 0 })
  const bound = await consoleSrv.listen(0)

  try {
    // Unauthorized API request rejected
    const unauth = await fetch(`${bound.bareUrl}/api/status`)
    assert.equal(unauth.status, 401)

    // Cross-origin request rejected
    const badOrigin = await fetch(`${bound.bareUrl}/api/status`, {
      headers: {
        'x-acd-token': consoleSrv.token,
        origin: 'https://evil.example.com',
      },
    })
    assert.equal(badOrigin.status, 403)

    // Evil Host header rejected (DNS rebinding protection)
    const badHost = await new Promise((resolve) => {
      const req = http.request({
        host: '127.0.0.1',
        port: bound.port,
        path: '/api/status',
        headers: { Host: 'evil.example.com', 'x-acd-token': consoleSrv.token },
      }, (res) => {
        res.resume()
        resolve(res.statusCode)
      })
      req.end()
    })
    assert.equal(badHost, 403)

    // HTML index loads cleanly and sets HttpOnly SameSite=Strict cookie
    const pageRes = await fetch(bound.url)
    assert.equal(pageRes.status, 200)
    const html = await pageRes.text()
    assert.ok(html.includes('acdRemote'))
    const setCookie = pageRes.headers.get('set-cookie') || ''
    assert.ok(setCookie.includes('HttpOnly') && setCookie.includes('SameSite=Strict'))

    // Authorized status + secrets never leaked
    const statusRes = await fetch(`${bound.bareUrl}/api/status`, {
      headers: { 'x-acd-token': consoleSrv.token },
    })
    assert.equal(statusRes.status, 200)
    const payload = await statusRes.json()
    assert.equal(payload.ok, true)
    assert.ok(Array.isArray(payload.relayPresets) && payload.relayPresets.length >= 9)

    // Connect password sets PBKDF2 verifier and reflects boolean status
    const pwRes = await fetch(`${bound.bareUrl}/api/security/password`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-acd-token': consoleSrv.token },
      body: JSON.stringify({ password: 'test-password-123' }),
    })
    assert.equal(pwRes.status, 200)
    const pwJson = await pwRes.json()
    assert.equal(pwJson.hasConnectPassword, true)

    // Start local-only unified proxy and run diagnostics
    const startRes = await fetch(`${bound.bareUrl}/api/relay/start`, {
      method: 'POST',
      headers: { 'x-acd-token': consoleSrv.token },
    })
    assert.equal(startRes.status, 200)
    const startJson = await startRes.json()
    assert.equal(startJson.status.running, true)
    assert.ok(startJson.status.localPort > 0)

    // Verify E2EE v2 password bind & /__agent/capabilities through unified proxy
    const proxyBase = `http://127.0.0.1:${startJson.status.localPort}`
    const health = await (await fetch(`${proxyBase}/__dsh/health`)).json()
    assert.equal(health.ok, true)
    assert.equal(health.agentBridge, true)
    assert.equal(health.e2eStrict, true)

    const plainBlocked = await fetch(`${proxyBase}/__agent/capabilities`)
    assert.equal(plainBlocked.status, 403)

    const hs = await (await fetch(`${proxyBase}/__dsh/handshake`)).json()
    const kp = makeClientKeyPair()
    const pwKey = pbkdf2Sync(
      Buffer.from('test-password-123', 'utf8'),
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
    const reqEnv = { v: 1, m: 'GET', p: '/__agent/capabilities', h: {} }
    const sealed = sealFrame({
      key: keys.c2s,
      sid: sidBytes,
      seq: 0,
      type: FRAME_DATA,
      plaintext: Buffer.from(JSON.stringify(reqEnv)),
      aadExtra: frameAadExtra('c2s', hs.tunnelId),
    })
    const e2eRes = await fetch(`${proxyBase}/__dsh/e2e`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', 'x-dsh-e2e-sid': bindData.sid, origin: proxyBase },
      body: encodeLengthPrefixed(sealed),
    })
    assert.equal(e2eRes.status, 200)
    const dec = new FrameDecoder()
    let meta = null
    const chunks = []
    for (const f of dec.push(Buffer.from(await e2eRes.arrayBuffer()))) {
      const opened = openFrame({ key: keys.s2c, sid: sidBytes, frame: f, aadExtra: frameAadExtra('s2c', hs.tunnelId) })
      if (opened.type === FRAME_CONTROL) meta = JSON.parse(opened.plaintext.toString('utf8'))
      else if (opened.type === FRAME_DATA) chunks.push(opened.plaintext)
      else if (opened.type === FRAME_CLOSE) break
    }
    assert.equal(meta?.s, 200)
    const cap = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    assert.equal(cap.ok, true)
    assert.equal(cap.platform, process.platform)
    assert.equal(cap.screens?.hostScreen, true)
    assert.equal(cap.screens?.hostScreenEnabled, false)
    assert.equal(cap.screens?.virtualScreen, true)
    assert.equal(cap.hermes?.authMode, 'basic')

    // The host-screen interface is routed to acdRemote's built-in service instead of DSH.
    const hostScreenEnv = { v: 1, m: 'GET', p: '/botmode/api/host-screen/state', h: {} }
    const hostScreenSealed = sealFrame({
      key: keys.c2s,
      sid: sidBytes,
      seq: 1,
      type: FRAME_DATA,
      plaintext: Buffer.from(JSON.stringify(hostScreenEnv)),
      aadExtra: frameAadExtra('c2s', hs.tunnelId),
    })
    const hostScreenRes = await fetch(`${proxyBase}/__dsh/e2e`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', 'x-dsh-e2e-sid': bindData.sid, origin: proxyBase },
      body: encodeLengthPrefixed(hostScreenSealed),
    })
    assert.equal(hostScreenRes.status, 200)
    const hostScreenDecoder = new FrameDecoder()
    let hostScreenMeta = null
    const hostScreenChunks = []
    for (const f of hostScreenDecoder.push(Buffer.from(await hostScreenRes.arrayBuffer()))) {
      const opened = openFrame({ key: keys.s2c, sid: sidBytes, frame: f, aadExtra: frameAadExtra('s2c', hs.tunnelId) })
      if (opened.type === FRAME_CONTROL) hostScreenMeta = JSON.parse(opened.plaintext.toString('utf8'))
      else if (opened.type === FRAME_DATA) hostScreenChunks.push(opened.plaintext)
      else if (opened.type === FRAME_CLOSE) break
    }
    assert.equal(hostScreenMeta?.s, 200)
    const hostScreenState = JSON.parse(Buffer.concat(hostScreenChunks).toString('utf8'))
    assert.equal(hostScreenState.enabled, false)
    assert.equal(hostScreenState.ok, true)

    // Diagnostics endpoint returns 5 checks (DSH, Antigravity, Codex, Hermes, Relay)
    const diagRes = await fetch(`${bound.bareUrl}/api/diagnostics`, {
      method: 'POST',
      headers: { 'x-acd-token': consoleSrv.token },
    })
    assert.equal(diagRes.status, 200)
    const diagJson = await diagRes.json()
    assert.equal(diagJson.report.checks.length, 5)
    assert.ok(diagJson.report.checks.some((c) => c.id === 'hermes'))

    // Clear password & stop
    const clrRes = await fetch(`${bound.bareUrl}/api/security/password`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-acd-token': consoleSrv.token },
      body: JSON.stringify({ clear: true }),
    })
    assert.equal((await clrRes.json()).hasConnectPassword, false)
  } finally {
    await runtime.stop()
    await consoleSrv.close()
    rmSync(home, { recursive: true, force: true })
  }
})
