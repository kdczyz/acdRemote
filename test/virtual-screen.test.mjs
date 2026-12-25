import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { createVirtualScreenService } from '../src/core/virtual-screen.mjs'

function makeTmpDir(prefix = 'acd-virtual-screen-') {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

async function listen(server, port = 0) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject)
      resolve()
    })
  })
  return server.address().port
}

function closeServer(server) {
  server.closeAllConnections?.()
  return new Promise((resolve) => server.close(() => resolve()))
}

function healthServer({ apiVersion = 4 } = {}) {
  return createServer((req, res) => {
    if (req.url !== '/healthz') {
      res.writeHead(404, { 'content-type': 'application/json' })
      res.end('{"ok":false}')
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({
      ok: true,
      api_version: apiVersion,
      frame_rate: 30,
      quality_mode: 'high',
      idle_mode: 'stop',
      capabilities: ['ensure', 'tile_stream', 'xtest_input'],
    }))
  })
}

test('virtual screen service reuses an existing compatible BotScreen gateway without restarting it', async () => {
  const home = makeTmpDir()
  const gateway = healthServer()
  const port = await listen(gateway)
  let healthChecks = 0
  let ensureCalls = 0
  const service = createVirtualScreenService({
    homeDir: home,
    gatewayUrl: `http://127.0.0.1:${port}`,
    bridgeFactory: () => ({
      health: async () => { healthChecks += 1; return { available: false } },
      diagnostics: () => ({ autoStartable: true, starting: false, backend: 'macos-vz-microvm' }),
      ensureGateway: async () => { ensureCalls += 1; return { available: true } },
    }),
  })
  try {
    const snapshot = await service.refresh({ force: true })
    assert.equal(snapshot.available, true)
    assert.equal(snapshot.frameRate, 30)
    assert.equal(snapshot.quality, 'high')
    assert.ok(snapshot.capabilities.includes('tile_stream'))
    assert.equal(healthChecks, 0)
    assert.equal(ensureCalls, 0)

    const ready = await service.ensureReady()
    assert.equal(ready.available, true)
    assert.equal(ensureCalls, 0)
  } finally {
    await closeServer(gateway)
    rmSync(home, { recursive: true, force: true })
  }
})

test('virtual screen service refuses to downgrade to an incompatible existing API', async () => {
  const home = makeTmpDir()
  const gateway = healthServer({ apiVersion: 3 })
  const port = await listen(gateway)
  const service = createVirtualScreenService({
    homeDir: home,
    gatewayUrl: `http://127.0.0.1:${port}`,
    bridgeFactory: () => ({
      health: async () => ({ available: false }),
      diagnostics: () => ({ autoStartable: true, starting: false, backend: 'macos-vz-microvm' }),
      ensureGateway: async () => ({ available: false }),
    }),
  })
  try {
    const snapshot = await service.refresh({ force: true })
    assert.equal(snapshot.available, false)
    assert.match(snapshot.error, /API v4/)
  } finally {
    await closeServer(gateway)
    rmSync(home, { recursive: true, force: true })
  }
})

test('virtual screen service starts BotScreen on demand and reports it ready', async () => {
  const home = makeTmpDir()
  const reserve = createServer()
  const port = await listen(reserve)
  await closeServer(reserve)
  let gateway = null
  let ensureCalls = 0
  const service = createVirtualScreenService({
    homeDir: home,
    gatewayUrl: `http://127.0.0.1:${port}`,
    bridgeFactory: () => ({
      health: async () => ({ available: false, error: 'gateway down' }),
      diagnostics: () => ({ autoStartable: true, starting: false, backend: 'macos-vz-microvm' }),
      ensureGateway: async () => {
        ensureCalls += 1
        gateway = healthServer()
        await listen(gateway, port)
        return { available: true }
      },
    }),
  })
  try {
    const before = await service.refresh({ force: true })
    assert.equal(before.available, false)
    assert.equal(before.autoStartable, true)
    const ready = await service.ensureReady()
    assert.equal(ready.available, true)
    assert.equal(ready.frameRate, 30)
    assert.equal(ensureCalls, 1)
  } finally {
    if (gateway) await closeServer(gateway)
    rmSync(home, { recursive: true, force: true })
  }
})
