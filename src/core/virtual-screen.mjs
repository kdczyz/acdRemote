/**
 * Built-in remote virtual-screen service for acdRemote.
 *
 * Reuses the dsh-quay-bot BotScreen interfaces unchanged:
 *   HTTP 127.0.0.1:6200  /healthz, /api/screens/*, /api/agent/*
 *   WS   /ws/screens/<bot>/stream  (screen frames down + input up)
 *   WS   /botmode/api/host-screen/ws, /botmode/api/screen/ws
 *
 * acdRemote owns lifecycle/status only. Screen capture, encoding and input
 * injection stay inside the vendored BotScreen gateway and its Linux MicroVM.
 */
import { existsSync } from 'node:fs'
import os from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
export const DEFAULT_VIRTUAL_SCREEN_ROOT = resolve(HERE, '..', '..', 'modules', 'virtual-screen')
export const DEFAULT_VIRTUAL_SCREEN_PORT = 6200
const READY_CACHE_MS = 3_000
const REQUIRED_API_VERSION = 4

function emptySnapshot(gatewayUrl) {
  return {
    available: false,
    managed: true,
    starting: false,
    autoStartable: null,
    backend: 'pending',
    gatewayUrl,
    platform: os.platform(),
    arch: os.arch(),
    error: '',
    frameRate: 0,
    quality: '',
    idleMode: '',
    capabilities: [],
    provisioning: null,
    checkedAt: 0,
  }
}

function snapshotFrom({ health, diagnostics, gatewayUrl, previous = null }) {
  const available = Boolean(health?.available)
  const error = String(health?.error || diagnostics?.error || '')
  const provisioning = diagnostics?.vm?.provisioning
  const showProvisioning = !available && provisioning && provisioning.phase && provisioning.phase !== 'idle'
  return {
    available,
    managed: true,
    starting: Boolean(diagnostics?.starting),
    autoStartable: diagnostics?.autoStartable === undefined
      ? previous?.autoStartable ?? null
      : Boolean(diagnostics.autoStartable),
    backend: String(diagnostics?.backend || previous?.backend || 'pending'),
    gatewayUrl: String(health?.gatewayUrl || gatewayUrl),
    platform: String(diagnostics?.platform || os.platform()),
    arch: String(diagnostics?.arch || os.arch()),
    error,
    frameRate: Number(health?.frame_rate || 0),
    quality: String(health?.quality_mode || ''),
    idleMode: String(health?.idle_mode || ''),
    capabilities: Array.isArray(health?.capabilities) ? health.capabilities : [],
    provisioning: showProvisioning ? provisioning : null,
    checkedAt: Date.now(),
  }
}

export function createVirtualScreenService({
  homeDir,
  moduleRoot = DEFAULT_VIRTUAL_SCREEN_ROOT,
  gatewayUrl = `http://127.0.0.1:${DEFAULT_VIRTUAL_SCREEN_PORT}`,
  adminToken = '',
  autoStart = true,
  logger = null,
  bridgeFactory = null,
} = {}) {
  const root = resolve(moduleRoot)
  const base = String(gatewayUrl || '').trim().replace(/\/+$/u, '')
  let bridge = null
  let bridgePromise = null
  let ensurePromise = null
  let snapshot = emptySnapshot(base)

  async function probeExistingGateway() {
    try {
      const response = await fetch(`${base}/healthz`, {
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(2500),
      })
      if (!response.ok) return null
      const data = await response.json()
      if (!data || data.ok === false) return null
      return { ...data, available: true, gatewayUrl: base }
    } catch {
      return null
    }
  }

  function compatibleExisting(health) {
    if (!health?.available) return false
    const apiVersion = Number(health.api_version || 0)
    if (apiVersion < REQUIRED_API_VERSION) return false
    const capabilities = Array.isArray(health.capabilities) ? health.capabilities : []
    return capabilities.includes('tile_stream')
  }

  async function getBridge() {
    if (bridge) return bridge
    if (!bridgePromise) {
      bridgePromise = (async () => {
        const hostEntry = join(root, 'host', 'screen.js')
        if (!existsSync(hostEntry)) throw new Error(`未找到内置虚拟屏模块: ${hostEntry}`)
        let instance
        if (typeof bridgeFactory === 'function') {
          instance = await bridgeFactory({ moduleRoot: root, gatewayUrl: base, logDir: join(homeDir, 'virtual-screen') })
        } else {
          const { ScreenBridge } = await import(pathToFileURL(hostEntry).href)
          instance = new ScreenBridge({
            // BotScreen data (VM disks, screens, logs) stays in the registered acdRemote home.
            logDir: join(homeDir, 'virtual-screen'),
            botscreenRoot: root,
            gatewayUrl: base,
            adminToken,
            autoSpawn: autoStart,
            logger,
          })
        }
        if (!instance || typeof instance.health !== 'function') {
          throw new Error('内置虚拟屏模块缺少 ScreenBridge 接口')
        }
        bridge = instance
        return bridge
      })()
      bridgePromise = bridgePromise.catch((error) => {
        bridgePromise = null
        snapshot = { ...snapshot, available: false, error: String(error?.message || error), checkedAt: Date.now() }
        throw error
      })
    }
    return bridgePromise
  }

  async function refresh({ force = false } = {}) {
    if (!force && snapshot.checkedAt && Date.now() - snapshot.checkedAt < READY_CACHE_MS) return { ...snapshot }
    try {
      const current = await getBridge()
      const diagnostics = typeof current.diagnostics === 'function' ? current.diagnostics() : null
      const existing = await probeExistingGateway()
      let health = null
      if (existing && compatibleExisting(existing)) {
        // A BotScreen gateway may already be owned by a running DSH instance. Reuse the
        // same API instead of treating a different module mount as stale and restarting it.
        health = existing
      } else if (existing) {
        health = {
          ...existing,
          available: false,
          error: `现有 BotScreen API v${Number(existing.api_version || 0)} 不兼容，需要 API v${REQUIRED_API_VERSION}`,
        }
      } else {
        health = await current.health()
      }
      snapshot = snapshotFrom({ health, diagnostics, gatewayUrl: base, previous: snapshot })
      return { ...snapshot }
    } catch (error) {
      snapshot = { ...snapshot, available: false, error: String(error?.message || error), checkedAt: Date.now() }
      return { ...snapshot }
    }
  }

  async function ensureReady({ timeoutMs = 60_000 } = {}) {
    if (snapshot.available && Date.now() - snapshot.checkedAt < READY_CACHE_MS) return { ...snapshot }
    if (ensurePromise) return ensurePromise
    ensurePromise = (async () => {
      try {
        const existing = await probeExistingGateway()
        if (compatibleExisting(existing)) {
          const diagnostics = (await getBridge()).diagnostics?.() || null
          snapshot = snapshotFrom({ health: existing, diagnostics, gatewayUrl: base, previous: snapshot })
          return { ...snapshot }
        }
        const current = await getBridge()
        const result = await current.ensureGateway({ timeoutMs })
        let health = null
        let diagnostics = null
        try {
          health = await probeExistingGateway()
          if (!health) health = await current.health()
          diagnostics = typeof current.diagnostics === 'function' ? current.diagnostics() : null
        } catch {}
        snapshot = snapshotFrom({ health: health || result, diagnostics, gatewayUrl: base, previous: snapshot })
        return { ...snapshot }
      } catch (error) {
        snapshot = { ...snapshot, available: false, error: String(error?.message || error), checkedAt: Date.now() }
        return { ...snapshot }
      }
    })().finally(() => {
      ensurePromise = null
    })
    return ensurePromise
  }

  return {
    kind: 'virtual-screen',
    moduleRoot: root,
    gatewayUrl: base,
    getSnapshot: () => ({ ...snapshot }),
    refresh,
    ensureReady,
  }
}
