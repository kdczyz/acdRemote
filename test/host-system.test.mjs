import test from 'node:test'
import assert from 'node:assert/strict'
import { getHostSystemInfo } from '../src/core/host-system.mjs'

test('host system info matches the gateway stats schema used by QuayBot', async () => {
  const info = await getHostSystemInfo({ sampleMs: 30 })
  assert.equal(info.ok, true)
  assert.equal(info.available, true)
  assert.equal(info.source, 'acdRemote')
  assert.equal(typeof info.hostname, 'string')
  assert.ok(info.hostname.length > 0)
  assert.ok(Number.isInteger(info.cpu.usage_percent))
  assert.ok(info.cpu.cores >= 1)
  assert.ok(info.memory.total_bytes > 0)
  assert.ok(info.memory.used_bytes <= info.memory.total_bytes)
  assert.ok(info.memory.usage_percent >= 0 && info.memory.usage_percent <= 100)
  assert.ok(info.disk.total_bytes >= 0)
  assert.ok(info.disk.usage_percent >= 0 && info.disk.usage_percent <= 100)
  assert.ok(Array.isArray(info.disk.mounts))
  assert.ok(info.uptime.seconds >= 0)
  assert.ok(!Number.isNaN(Date.parse(info.uptime.boot_time)))
})
