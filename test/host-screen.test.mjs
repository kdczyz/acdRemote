import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { createHostScreenService } from '../src/core/host-screen.mjs'
import { connectWebSocket } from '../modules/remote/src/ws.mjs'
import { MSG_TYPE, parseDshvPacket } from '../modules/host-screen/host/protocol.js'

function makeTmpDir(prefix = 'acd-host-screen-') {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

async function freePort() {
  const reserve = net.createServer()
  await new Promise((resolve, reject) => {
    reserve.once('error', reject)
    reserve.listen(0, '127.0.0.1', resolve)
  })
  const port = reserve.address().port
  await new Promise((resolve) => reserve.close(resolve))
  return port
}

function api(base, route, { token, method = 'GET', body } = {}) {
  return fetch(`http://127.0.0.1:${base.port}/botmode/api/host-screen${route}`, {
    method,
    headers: {
      accept: 'application/json',
      ...(token ? { 'x-acd-host-screen-token': token } : {}),
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(5000),
  })
}

test('embedded host-screen service protects its shared interface with a per-process token', async () => {
  const home = makeTmpDir()
  const service = createHostScreenService({
    homeDir: home,
    port: await freePort(),
    logger: { info() {}, warn() {}, error() {} },
    getSettings: () => ({ hostScreen: { enabled: false, fps: 30, bitrateKbps: 10_000, display: '' } }),
  })
  try {
    const target = await service.start()
    const unauthorized = await api(target, '/state')
    assert.equal(unauthorized.status, 403)

    const stateResponse = await api(target, '/state', { token: target.token })
    assert.equal(stateResponse.status, 200)
    const state = await stateResponse.json()
    assert.equal(state.enabled, false)
    assert.equal(state.running, false)
    assert.equal(typeof state.available, 'boolean')

    const configResponse = await api(target, '/config', { token: target.token })
    assert.equal(configResponse.status, 200)
    const config = await configResponse.json()
    assert.equal(config.ok, true)
    assert.equal(config.config.fps, 30)
  } finally {
    await service.shutdown()
    rmSync(home, { recursive: true, force: true })
  }
})

test('embedded host-screen streams synthetic frames over the DSH host-screen WebSocket route', {
  skip: process.platform !== 'darwin',
  timeout: 25_000,
}, async () => {
  const home = makeTmpDir()
  let settings = { hostScreen: { enabled: false, fps: 15, bitrateKbps: 2000, display: '' } }
  const service = createHostScreenService({
    homeDir: home,
    source: 'synthetic',
    port: await freePort(),
    logger: { info() {}, warn() {}, error() {} },
    getSettings: () => settings,
    saveSettings: async (patch) => { settings = { ...settings, ...patch } },
  })
  let ws = null
  try {
    const target = await service.start()
    const enabledResponse = await api(target, '/config', {
      token: target.token,
      method: 'PUT',
      body: { enabled: true, fps: 15, bitrateKbps: 2000 },
    })
    assert.equal(enabledResponse.status, 200)
    assert.equal(settings.hostScreen.enabled, true)

    ws = await connectWebSocket(`ws://127.0.0.1:${target.port}/botmode/api/host-screen/ws?clientId=test&label=TestViewer`, {
      headers: { 'x-acd-host-screen-token': target.token },
      timeoutMs: 6000,
      maxPayload: 16 * 1024 * 1024,
    })
    let videoFrames = 0
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out waiting for DSHV video frame (got ${videoFrames})`)), 12_000)
      ws.on('message', (buf, isText) => {
        if (isText) return
        const packet = parseDshvPacket(buf)
        if (!packet) return
        if (packet.msgType === MSG_TYPE.VIDEO_FRAME) videoFrames += 1
        if (videoFrames > 0) {
          clearTimeout(timer)
          resolve()
        }
      })
      ws.on('error', (error) => {
        clearTimeout(timer)
        reject(error)
      })
    })
    assert.ok(videoFrames > 0)
  } finally {
    try { ws?.close?.(1000, 'test done') } catch {}
    await service.shutdown()
    rmSync(home, { recursive: true, force: true })
  }
})
