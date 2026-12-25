/**
 * Lightweight host system metrics for acdRemote's remote "主机信息" sidebar card.
 *
 * The response is shaped like BotScreen's `/api/system` endpoint so QuayBot can parse it
 * with the same `parseGatewaySystemStats` implementation used by DSH:
 *   { ok, hostname, platform, cpu:{usage_percent,cores,load_avg}, memory:{...}, disk:{...}, uptime:{...} }
 */
import os from 'node:os'
import path from 'node:path'
import { statfsSync } from 'node:fs'

function clampPercent(value) {
  const n = Number(value)
  if (!Number.isFinite(n)) return 0
  return Math.max(0, Math.min(100, Math.round(n)))
}

function snapshotCpuTimes() {
  return os.cpus().map((cpu) => ({ ...cpu.times }))
}

function cpuTotals(times) {
  let idle = 0
  let total = 0
  for (const t of times) {
    idle += Number(t.idle || 0)
    total += Number(t.user || 0) + Number(t.nice || 0) + Number(t.sys || 0) + Number(t.idle || 0) + Number(t.irq || 0)
  }
  return { idle, total }
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function sampleCpuPercent(sampleMs = 100) {
  const before = cpuTotals(snapshotCpuTimes())
  await delay(Math.max(20, Math.min(1000, Number(sampleMs) || 100)))
  const after = cpuTotals(snapshotCpuTimes())
  const totalDelta = after.total - before.total
  const idleDelta = after.idle - before.idle
  if (totalDelta <= 0) return 0
  return clampPercent((1 - idleDelta / totalDelta) * 100)
}

function defaultDiskPath() {
  if (process.platform === 'win32') {
    const drive = String(process.env.SystemDrive || 'C:').replace(/[\\/]+$/, '')
    return `${drive}\\`
  }
  return '/'
}

function readDisk(diskPath = '') {
  const requested = String(diskPath || '').trim()
  const target = requested || defaultDiskPath()
  const report = {
    path: target,
    ok: false,
    total_bytes: 0,
    used_bytes: 0,
    free_bytes: 0,
    usage_percent: 0,
  }
  try {
    const stat = statfsSync(target)
    const blockSize = Number(stat.bsize || 0)
    const totalBytes = Math.max(0, Number(stat.blocks || 0) * blockSize)
    const freeBytes = Math.max(0, Number(stat.bavail ?? stat.bfree ?? 0) * blockSize)
    const usedBytes = Math.max(0, totalBytes - freeBytes)
    report.ok = true
    report.total_bytes = totalBytes
    report.used_bytes = usedBytes
    report.free_bytes = freeBytes
    report.usage_percent = totalBytes > 0 ? clampPercent((usedBytes * 100) / totalBytes) : 0
  } catch (error) {
    report.error = String(error?.message || error)
  }
  return report
}

export async function getHostSystemInfo({ diskPath = '', sampleMs = 100 } = {}) {
  const cpus = os.cpus()
  const cores = typeof os.availableParallelism === 'function'
    ? os.availableParallelism()
    : Math.max(1, cpus.length)
  const totalBytes = Math.max(0, os.totalmem())
  const availableBytes = Math.max(0, os.freemem())
  const usedBytes = Math.max(0, totalBytes - availableBytes)
  const memoryPercent = totalBytes > 0 ? clampPercent((usedBytes * 100) / totalBytes) : 0
  const load = typeof os.loadavg === 'function' ? os.loadavg() : [0, 0, 0]
  const uptimeSeconds = typeof os.uptime === 'function' ? Math.max(0, os.uptime()) : 0
  const bootTime = new Date(Date.now() - uptimeSeconds * 1000).toISOString()
  const disk = readDisk(diskPath)
  const cpuPercent = await sampleCpuPercent(sampleMs)

  return {
    ok: true,
    available: true,
    source: 'acdRemote',
    hostname: os.hostname(),
    platform: `${os.platform()} ${os.release()}`,
    arch: os.arch(),
    picked_disk: path.basename(disk.path) || disk.path,
    cpu: {
      usage_percent: cpuPercent,
      cores: Math.max(1, cores),
      load_avg: {
        '1m': Number(load[0] || 0),
        '5m': Number(load[1] || 0),
        '15m': Number(load[2] || 0),
      },
    },
    memory: {
      usage_percent: memoryPercent,
      used_bytes: usedBytes,
      total_bytes: totalBytes,
      available_bytes: availableBytes,
    },
    disk: {
      path: disk.path,
      total_bytes: disk.total_bytes,
      used_bytes: disk.used_bytes,
      free_bytes: disk.free_bytes,
      usage_percent: disk.usage_percent,
      mounts: [disk],
    },
    uptime: {
      seconds: uptimeSeconds,
      boot_time: bootTime,
    },
    collected_at: new Date().toISOString(),
  }
}
