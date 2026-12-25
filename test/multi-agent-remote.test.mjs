import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, createHmac, createPublicKey, diffieHellman, generateKeyPairSync, pbkdf2Sync, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { test } from 'node:test'

import {
  DEFAULT_APP_LOGIN_KEY,
  agentDeviceKey,
  defaultDeviceKey,
  deleteAgentRemote,
  enrollAgentRemote,
  isValidDeviceKey,
  loginWithGitHub,
  loginWithPassword,
  publicIdentityView,
  registerAccount,
  saveIdentity,
} from '../src/auth.mjs'
import { AcdRemoteRuntime } from '../src/runtime.mjs'
import { createConsoleServer } from '../src/console-server.mjs'
import { createGatewayServer } from '../relay-server/src/gateway-server.mjs'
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
import { b64u, unb64u, waitFor } from '../src/core/util.mjs'

const require = createRequire(import.meta.url)
const { createIdentityVault } = require('../electron/vault.cjs')

function makeTmpDir(prefix = 'acd-multi-remote-') {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

function makeTestSafeStorage() {
  const key = randomBytes(32)
  return {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => 'keychain',
    encryptString(plaintext) {
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, iv)
      const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
      return Buffer.concat([iv, cipher.getAuthTag(), ciphertext])
    },
    decryptString(payload) {
      const buffer = Buffer.from(payload)
      const decipher = createDecipheriv('aes-256-gcm', key, buffer.subarray(0, 12))
      decipher.setAuthTag(buffer.subarray(12, 28))
      return Buffer.concat([decipher.update(buffer.subarray(28)), decipher.final()]).toString('utf8')
    },
  }
}

function makeClientKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  return {
    privateKey,
    spki: b64u(publicKey.export({ format: 'der', type: 'spki' })),
  }
}

async function e2eRequestWithPassword(proxyBase, connectPassword, method, reqPath) {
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
  const sealed = sealFrame({
    key: keys.c2s,
    sid: sidBytes,
    seq: 0,
    type: FRAME_DATA,
    plaintext: Buffer.from(JSON.stringify({ v: 1, m: method, p: reqPath, h: {} })),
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
  return { hs, status: meta?.s || 0, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }
}

function withoutProxyEnv(fn) {
  const keys = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'NO_PROXY', 'no_proxy']
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]))
  for (const key of keys) delete process.env[key]
  return Promise.resolve().then(fn).finally(() => {
    for (const key of keys) {
      if (previous[key] === undefined) delete process.env[key]
      else process.env[key] = previous[key]
    }
  })
}

test('deviceKey helpers satisfy relay regex and differentiate agents deterministically', () => {
  const hostileHome = '/Users/测试 用户/.acd-remote:with/special.chars/' + 'x'.repeat(120)
  const hostileHost = 'My MacBook Pro.local:2026'
  const machineKey = defaultDeviceKey(hostileHome, hostileHost)
  assert.equal(isValidDeviceKey(machineKey), true)

  const dshKey1 = agentDeviceKey(hostileHome, 'dsh', hostileHost)
  const dshKey2 = agentDeviceKey(hostileHome, 'dsh', hostileHost)
  const agyKey = agentDeviceKey(hostileHome, 'antigravity', hostileHost)
  const codexKey = agentDeviceKey(hostileHome, 'codex', hostileHost)
  const hermesKey = agentDeviceKey(hostileHome, 'hermes', hostileHost)
  assert.equal(dshKey1, dshKey2)
  assert.equal(new Set([dshKey1, agyKey, codexKey, hermesKey]).size, 4)
  for (const key of [dshKey1, agyKey, codexKey, hermesKey]) {
    assert.equal(isValidDeviceKey(key), true)
    assert.match(key, /^[a-zA-Z0-9_-]{8,64}$/)
  }
})

test('vault accepts v2 session-only account identity and publicIdentityView masks all secrets', () => {
  const home = makeTmpDir()
  try {
    const vault = createIdentityVault({ homeDir: home, safeStorage: makeTestSafeStorage(), platform: 'darwin' })
    const saved = saveIdentity(home, {
      version: 2,
      kind: 'account',
      gatewayUrl: 'https://relay.example.dev',
      email: 'alice@example.com',
      slug: 'h0123456789abcdef',
      sessionCookie: 'dsh_hub_user=super-secret-cookie',
      accountTicketSecret: 'super-secret-ticket',
      deviceName: 'Alice Mac',
      authKind: 'account',
      remotes: {},
    }, vault)
    const loaded = vault.load()
    assert.equal(loaded.version, 2)
    assert.equal(loaded.sessionCookie, 'dsh_hub_user=super-secret-cookie')

    const view = publicIdentityView(saved)
    assert.equal(view.loggedIn, true)
    assert.equal(view.mode, 'account')
    assert.equal(view.remoteCount, 0)
    assert.equal(view.hasSessionCookie, true)
    assert.equal(view.hasTicketSecret, true)
    assert.ok(!JSON.stringify(view).includes('super-secret-cookie'))
    assert.ok(!JSON.stringify(view).includes('super-secret-ticket'))
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('login allocates zero remotes and runtime dynamically allocates, scopes, pauses, reuses, and unbinds per online agent', async () => {
  const hubDir = makeTmpDir('acd-hub-test-')
  const homeDir = makeTmpDir('acd-client-test-')
  const sentCodes = new Map()
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminPort: null,
    dataDir: hubDir,
    randomSlug: true,
    requireAccount: true,
    appLoginKey: DEFAULT_APP_LOGIN_KEY,
    accountTicketSecret: 'hub-ticket-secret-123456',
    sendMail: async ({ to, code }) => { sentCodes.set(to, code) },
    logger: { info() {}, warn() {}, error() {} },
  })
  const addr = await hub.listen()
  const hubUrl = `http://127.0.0.1:${addr.port}`

  let agyOnline = false
  let codexOnline = false
  const runtime = new AcdRemoteRuntime({
    homeDir,
    localPort: 0,
    lanPort: 0,
    agentBridgeOptions: {
      discoverAntigravityOverride: async () => (agyOnline ? { pid: 123, httpPort: 50001, csrfToken: 'csrf', lsVersion: '1.2.3', transportMode: 'DESKTOP_HUB' } : null),
      codexStatusOverride: async () => ({
        available: true,
        running: codexOnline,
        desktopRunning: codexOnline,
        daemonRunning: codexOnline,
        installed: true,
        transportMode: codexOnline ? 'DESKTOP_SHARED_PROXY' : 'CODEX_APP_SERVER',
        daemonReused: codexOnline,
      }),
      discoverHermesOverride: async () => ({ available: false, running: false, transportMode: 'UNAVAILABLE' }),
    },
  })
  const consoleSrv = createConsoleServer({ runtime, port: 0 })
  const consoleBound = await consoleSrv.listen(0)

  try {
    await withoutProxyEnv(async () => {
      // 1) 发送验证码并直接调用 registerAccount / loginWithPassword：registerDevice=false 严格不分配 remote
      await runtime.sendCode({ gatewayUrl: hubUrl, email: 'user@example.com', purpose: 'register' })
      const code = sentCodes.get('user@example.com')
      assert.ok(code)
      const regId = await registerAccount({
        homeDir,
        gatewayUrl: hubUrl,
        email: 'user@example.com',
        code,
        password: 'Password1234',
        deviceName: 'Workstation',
      })
      assert.equal(regId.version, 2)
      assert.equal(Object.keys(regId.remotes).length, 0)
      assert.equal(hub.accountStore.listHosts('user@example.com').length, 0)

      const loginId = await loginWithPassword({
        homeDir,
        gatewayUrl: hubUrl,
        email: 'user@example.com',
        password: 'Password1234',
        deviceName: 'Workstation',
      })
      assert.equal(loginId.version, 2)
      assert.ok(loginId.sessionCookie.startsWith('dsh_hub_user='))
      assert.equal(Object.keys(loginId.remotes).length, 0)
      assert.equal(hub.accountStore.listHosts('user@example.com').length, 0)

      // 启动运行时：未运行的 Agent 不得分配 remote（若本机恰好运行了真实 dsh web，仅 dsh 会被自动挂载）
      runtime.setConnectPassword('test-pass-12345')
      const afterStart = await runtime.start()
      assert.equal(afterStart.account.loggedIn, true)
      assert.equal(afterStart.account.mode, 'account')
      assert.equal(afterStart.relay.mode, 'multi')
      const dshOnline = Boolean(afterStart.relay.remotes.dsh.online)
      const baseCount = dshOnline ? 1 : 0
      assert.equal(afterStart.relay.assignedCount, baseCount)
      assert.equal(afterStart.relay.activeCount, baseCount)
      assert.equal(afterStart.relay.remotes.antigravity.assigned, false)
      assert.equal(afterStart.relay.remotes.codex.assigned, false)
      assert.equal(afterStart.relay.remotes.hermes.assigned, false)
      assert.equal(hub.accountStore.listHosts('user@example.com').length, baseCount)

      // 2) Antigravity 上线 -> 自动分配独立 remote
      agyOnline = true
      const withAgy = await runtime.refreshProbes()
      assert.equal(withAgy.relay.assignedCount, baseCount + 1)
      assert.equal(withAgy.relay.activeCount, baseCount + 1)
      const agyRemote = withAgy.relay.remotes.antigravity
      assert.ok(agyRemote.hostId.endsWith(`/remote${baseCount + 1}`))
      assert.equal(withAgy.relay.remotes.codex.assigned, false)
      assert.equal(withAgy.relay.remotes.hermes.assigned, false)

      await waitFor(() => {
        const room = hub.rooms.get(agyRemote.hostId)
        return room && room.allAgents.size > 0
      }, { timeoutMs: 8_000, label: 'antigravity tunnel connected' })
      const serverHosts1 = hub.accountStore.listHosts('user@example.com')
      assert.equal(serverHosts1.length, baseCount + 1)
      const agyServerHost = serverHosts1.find((h) => h.hostId === agyRemote.hostId)
      assert.equal(agyServerHost?.agentType, 'antigravity')
      assert.equal(hub.rooms.get(agyRemote.hostId).getStatsSnapshot().agentType, 'antigravity')

      // 验证 Antigravity 专属代理的 tunnelId 与作用域隔离
      const agyBase = `http://127.0.0.1:${agyRemote.localPort}`
      const capCheck = await e2eRequestWithPassword(agyBase, 'test-pass-12345', 'GET', '/__agent/capabilities')
      assert.equal(capCheck.hs.tunnelId, agyRemote.hostId)
      assert.equal(capCheck.status, 200)
      assert.equal(capCheck.json.primaryAgent, 'antigravity')
      assert.equal(capCheck.json.antigravity.available, true)
      assert.equal(capCheck.json.codex.available, false)
      assert.equal(capCheck.json.hermes.available, false)
      assert.equal(capCheck.json.dshAvailable, false)

      const hermesBlocked = await e2eRequestWithPassword(agyBase, 'test-pass-12345', 'GET', '/__agent/hermes/health')
      assert.equal(hermesBlocked.status, 403)
      assert.equal(hermesBlocked.json.error, 'agent_scope_mismatch')

      const dshBlocked = await e2eRequestWithPassword(agyBase, 'test-pass-12345', 'GET', '/index.html')
      assert.equal(dshBlocked.status, 403)
      assert.equal(dshBlocked.json.error, 'agent_scope_mismatch')

      // 3) Codex 也上线 -> 分配下一个独立 remote
      codexOnline = true
      const withBoth = await runtime.refreshProbes()
      assert.equal(withBoth.relay.assignedCount, baseCount + 2)
      assert.equal(withBoth.relay.activeCount, baseCount + 2)
      const codexRemote = withBoth.relay.remotes.codex
      assert.ok(codexRemote.hostId.endsWith(`/remote${baseCount + 2}`))
      assert.notEqual(codexRemote.hostId, agyRemote.hostId)

      await waitFor(() => {
        const room = hub.rooms.get(codexRemote.hostId)
        return room && room.allAgents.size > 0
      }, { timeoutMs: 8_000, label: 'codex tunnel connected' })
      assert.equal(hub.accountStore.listHosts('user@example.com').length, baseCount + 2)

      // 4) Antigravity 离线 -> 暂停其隧道但保留原槽位；Codex 保持在线
      agyOnline = false
      const afterAgyOff = await runtime.refreshProbes()
      assert.equal(afterAgyOff.relay.assignedCount, baseCount + 2)
      assert.equal(afterAgyOff.relay.activeCount, baseCount + 1)
      assert.equal(afterAgyOff.relay.remotes.antigravity.active, false)
      assert.equal(afterAgyOff.relay.remotes.antigravity.assigned, true)
      assert.equal(afterAgyOff.relay.remotes.antigravity.hostId, agyRemote.hostId)
      assert.equal(afterAgyOff.relay.remotes.codex.active, true)

      // 5) Antigravity 重连 -> 复用原槽位，不新增 remote
      agyOnline = true
      const afterAgyBack = await runtime.refreshProbes()
      assert.equal(afterAgyBack.relay.remotes.antigravity.hostId, agyRemote.hostId)
      assert.equal(afterAgyBack.relay.remotes.antigravity.active, true)
      assert.equal(hub.accountStore.listHosts('user@example.com').length, baseCount + 2)

      // 6) 通过控制台 API 手动解绑 Antigravity -> 服务端删除，本地禁用自动分配
      const unbindRes = await fetch(`${consoleBound.bareUrl}/api/remotes/antigravity/unbind`, {
        method: 'POST',
        headers: { 'x-acd-token': consoleSrv.token },
      })
      assert.equal(unbindRes.status, 200)
      const unbindJson = await unbindRes.json()
      assert.equal(unbindJson.ok, true)
      assert.equal(unbindJson.serverDeleted, true)
      assert.equal(hub.accountStore.listHosts('user@example.com').length, baseCount + 1)

      const afterRefreshStillUnbound = await runtime.refreshProbes()
      assert.equal(afterRefreshStillUnbound.relay.remotes.antigravity.assigned, false)
      assert.equal(afterRefreshStillUnbound.relay.remotes.antigravity.disabled, true)

      // 7) 重新启用自动分配 -> 立即重新分配并上线
      const bindRes = await fetch(`${consoleBound.bareUrl}/api/remotes/antigravity/bind`, {
        method: 'POST',
        headers: { 'x-acd-token': consoleSrv.token },
      })
      assert.equal(bindRes.status, 200)
      const bindJson = await bindRes.json()
      assert.equal(bindJson.ok, true)
      assert.equal(bindJson.assigned, true)
      assert.equal(hub.accountStore.listHosts('user@example.com').length, baseCount + 2)

      // 8) 验证单账号主机上限已放宽（突破旧的 remote10 限制）
      for (let i = 0; i < 12; i += 1) {
        const extra = hub.accountStore.createHost({ email: 'user@example.com', label: `extra-${i}` })
        assert.equal(extra.ok, true)
      }
      assert.ok(hub.accountStore.listHosts('user@example.com').length >= 14)
    })
  } finally {
    await runtime.stop()
    await consoleSrv.close()
    await hub.close()
    rmSync(hubDir, { recursive: true, force: true })
    rmSync(homeDir, { recursive: true, force: true })
  }
})

test('GitHub login with purpose=session returns session cookie without allocating a remote', async () => {
  const hubDir = makeTmpDir('acd-gh-hub-')
  const homeDir = makeTmpDir('acd-gh-client-')
  let receivedPurpose = ''
  const hub = createGatewayServer({
    host: '127.0.0.1',
    port: 0,
    adminPort: null,
    dataDir: hubDir,
    randomSlug: true,
    requireAccount: true,
    githubClientId: 'test-gh-id',
    githubClientSecret: 'test-gh-secret',
    githubFetcher: async (url) => {
      if (String(url).includes('access_token')) {
        return { ok: true, json: async () => ({ access_token: 'fake-token' }) }
      }
      if (String(url).includes('/user/emails')) {
        return { ok: true, json: async () => ([{ email: 'gh@example.com', primary: true, verified: true }]) }
      }
      return { ok: true, json: async () => ({ id: 424242, login: 'ghuser', name: 'GH User', email: 'gh@example.com' }) }
    },
    accountTicketSecret: 'gh-ticket-secret',
    logger: { info() {}, warn() {}, error() {} },
  })
  const addr = await hub.listen()
  const hubUrl = `http://127.0.0.1:${addr.port}`

  try {
    await withoutProxyEnv(async () => {
      const identity = await loginWithGitHub({
        homeDir,
        gatewayUrl: hubUrl,
        deviceName: 'GH Mac',
        timeoutMs: 5000,
        openExternal: async (authUrl) => {
          const parsed = new URL(authUrl)
          const state = parsed.searchParams.get('state')
          receivedPurpose = hub.accountStore.githubStates.get(state)?.purpose || ''
          const cbRes = await fetch(`${hubUrl}/auth/github/callback?code=fake-code&state=${encodeURIComponent(state)}`, { redirect: 'manual' })
          assert.equal(cbRes.status, 302)
          const dest = cbRes.headers.get('location')
          const localRes = await fetch(dest)
          assert.equal(localRes.status, 200)
          await localRes.text()
        },
      })
      assert.equal(receivedPurpose, 'session')
      assert.equal(identity.version, 2)
      assert.equal(identity.authKind, 'github')
      assert.ok(identity.sessionCookie.startsWith('dsh_hub_user='))
      assert.equal(Object.keys(identity.remotes).length, 0)
      assert.equal(hub.accountStore.listHosts('gh@example.com').length, 0)
    })
  } finally {
    await hub.close()
    rmSync(hubDir, { recursive: true, force: true })
    rmSync(homeDir, { recursive: true, force: true })
  }
})

test('enrollAgentRemote and deleteAgentRemote fall back gracefully on legacy relay without /enroll or /delete', async () => {
  const home = makeTmpDir('acd-legacy-fallback-')
  let createCalls = 0
  let revokeCalls = 0
  const server = createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    const respond = (status, obj) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(obj))
    }
    if (req.method === 'POST' && url.pathname === '/api/account/hosts/enroll') {
      return respond(404, { error: 'not_found' })
    }
    if (req.method === 'POST' && url.pathname === '/api/account/hosts') {
      createCalls += 1
      return respond(201, {
        ok: true,
        host: { hostId: 'legacy/remote1', deviceName: 'remote1', label: 'PC · DSH', publicUrl: `${base}/legacy/remote1` },
        agentSecret: 'legacy-secret-123456',
      })
    }
    if (req.method === 'GET' && url.pathname === '/api/account/host/ticket-secret') {
      assert.equal(req.headers['x-agent-host-id'], 'legacy/remote1')
      assert.equal(req.headers['x-agent-secret'], 'legacy-secret-123456')
      return respond(200, { ok: true, hostId: 'legacy/remote1', accountTicketSecret: 'fetched-ticket-secret' })
    }
    if (req.method === 'POST' && url.pathname === '/api/account/hosts/delete') {
      return respond(404, { error: 'not_found' })
    }
    if (req.method === 'POST' && url.pathname === '/api/account/hosts/revoke') {
      revokeCalls += 1
      return respond(409, { ok: false, error: 'primary_host', message: '主设备 remote1 不能移除' })
    }
    respond(404, { error: 'not_found' })
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const base = `http://127.0.0.1:${server.address().port}`

  try {
    await withoutProxyEnv(async () => {
      const initial = saveIdentity(home, {
        version: 2,
        kind: 'account',
        gatewayUrl: base,
        email: 'legacy@example.com',
        sessionCookie: 'dsh_hub_user=fake',
        remotes: {},
      })
      const enrolled1 = await enrollAgentRemote({ homeDir: home, identity: initial, agentType: 'dsh' })
      assert.equal(createCalls, 1)
      assert.equal(enrolled1.remote.hostId, 'legacy/remote1')
      assert.equal(enrolled1.remote.accountTicketSecret, 'fetched-ticket-secret')

      // 第二次复用本地记录，不重复调用老接口创建新 remote
      const enrolled2 = await enrollAgentRemote({ homeDir: home, identity: enrolled1.identity, agentType: 'dsh' })
      assert.equal(createCalls, 1)
      assert.equal(enrolled2.reusedLocal, true)

      const del = await deleteAgentRemote({ homeDir: home, identity: enrolled2.identity, agentType: 'dsh' })
      assert.equal(revokeCalls, 1)
      assert.equal(del.removed, true)
      assert.equal(del.serverDeleted, false)
      assert.ok(del.serverWarning.includes('remote1'))
      assert.equal(Object.keys(del.identity.remotes).length, 0)
    })
  } finally {
    server.closeAllConnections?.()
    await new Promise((resolve) => server.close(resolve))
    rmSync(home, { recursive: true, force: true })
  }
})
