import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { loginWithGitHub } from '../src/auth.mjs'

function makeTmpDir(prefix = 'acd-github-login-') {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  return `http://127.0.0.1:${server.address().port}`
}

function closeServer(server) {
  server.closeAllConnections?.()
  return new Promise((resolve) => server.close(() => resolve()))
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

function fakeRelay({ startMode = 'ok' } = {}) {
  const state = { returnUrl: '', ticket: '', exchanges: 0, startRequested: false }
  const server = createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    if (req.method === 'GET' && url.pathname === '/api/auth/github/start') {
      state.startRequested = true
      if (startMode === 'disabled') {
        res.writeHead(404, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ ok: false, error: 'github_oauth_disabled' }))
        return
      }
      state.returnUrl = url.searchParams.get('returnUrl') || ''
      res.writeHead(302, {
        location: 'https://github.com/login/oauth/authorize?client_id=test-client&state=fake-state',
        'cache-control': 'no-store',
      })
      res.end()
      return
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/github/plugin-ticket') {
      state.exchanges += 1
      const chunks = []
      req.on('data', (chunk) => chunks.push(chunk))
      req.on('end', () => {
        let body = {}
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch {}
        if (body.ticket !== state.ticket) {
          res.writeHead(401, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ ok: false, error: 'plugin_ticket_invalid', message: '票据无效' }))
          return
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({
          ok: true,
          email: 'github-user@example.com',
          hostId: 'github-user/remote2',
          slug: 'github-user',
          secret: 'github-device-secret',
          publicUrl: `${state.gatewayUrl}/github-user/remote2`,
          // 服务端返回的 gatewayUrl 是入口 URL，客户端必须使用发起 OAuth 的中继根地址。
          gatewayUrl: `${state.gatewayUrl}/github-user/remote2`,
          deviceLabel: 'GitHub Mac',
          accountTicketSecret: 'github-ticket-secret',
        }))
      })
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: false, error: 'not_found' }))
  })
  return { server, state }
}

test('GitHub login uses a loopback callback, consumes the ticket, and stores a github identity', async () => {
  const home = makeTmpDir()
  const { server, state } = fakeRelay()
  const base = await listen(server)
  state.gatewayUrl = base
  state.ticket = 'one-time-github-ticket'
  let saved = null
  const store = {
    load: () => saved,
    save: (identity) => { saved = identity },
    clear: () => { saved = null },
  }
  try {
    await withoutProxyEnv(async () => {
      const identity = await loginWithGitHub({
        homeDir: home,
        gatewayUrl: `${base}/`,
        deviceName: 'GitHub Mac',
        deviceKey: 'github-device-key',
        identityStore: store,
        timeoutMs: 3000,
        openExternal: async (authUrl) => {
          assert.equal(new URL(authUrl).hostname, 'github.com')
          assert.ok(state.returnUrl.startsWith('http://127.0.0.1:'))
          const response = await fetch(`${state.returnUrl}&dsh_github_ticket=${state.ticket}`)
          assert.equal(response.status, 200)
          await response.text()
        },
      })
      assert.equal(identity.authKind, 'github')
      assert.equal(identity.gatewayUrl, base)
      assert.equal(identity.hostId, 'github-user/remote2')
      assert.equal(identity.secret, 'github-device-secret')
      assert.equal(identity.email, 'github-user@example.com')
      assert.equal(identity.deviceName, 'GitHub Mac')
      assert.equal(identity.deviceKey, 'github-device-key')
      assert.equal(state.exchanges, 1)
      assert.equal(saved.hostId, 'github-user/remote2')
    })
  } finally {
    await closeServer(server)
    rmSync(home, { recursive: true, force: true })
  }
})

test('GitHub login reports relays where GitHub OAuth is disabled', async () => {
  const home = makeTmpDir()
  const { server } = fakeRelay({ startMode: 'disabled' })
  const base = await listen(server)
  try {
    await withoutProxyEnv(async () => {
      await assert.rejects(
        loginWithGitHub({
          homeDir: home,
          gatewayUrl: base,
          deviceName: 'GitHub Mac',
          timeoutMs: 2000,
          openExternal: async () => { throw new Error('should not open browser') },
        }),
        /未启用 GitHub OAuth/,
      )
    })
  } finally {
    await closeServer(server)
    rmSync(home, { recursive: true, force: true })
  }
})

test('GitHub login can be cancelled while waiting for browser authorization', async () => {
  const home = makeTmpDir()
  const { server, state } = fakeRelay()
  const base = await listen(server)
  state.gatewayUrl = base
  const controller = new AbortController()
  try {
    await withoutProxyEnv(async () => {
      const pending = loginWithGitHub({
        homeDir: home,
        gatewayUrl: base,
        timeoutMs: 5000,
        signal: controller.signal,
        openExternal: async () => {},
      })
      const startedAt = Date.now()
      while (!state.startRequested && Date.now() - startedAt < 1500) {
        await new Promise((resolve) => setTimeout(resolve, 20))
      }
      assert.equal(state.startRequested, true)
      controller.abort()
      await assert.rejects(pending, /已取消/)
    })
  } finally {
    await closeServer(server)
    rmSync(home, { recursive: true, force: true })
  }
})
