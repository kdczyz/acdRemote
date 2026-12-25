/**
 * acdRemote 统一宿主机运行时。
 *
 * 工作模式：
 *   1. account（默认账号模式）：登录只建立账号会话（不提前分配 remote），
 *      当本机 DSH / Antigravity / Codex / Hermes 实际在线时，分别按稳定合法的 deviceKey
 *      幂等分配独立的 remoteN，并为每个在线 Agent 维护独立的 E2EE 代理（独立 tunnelId）与三泳道；
 *      Agent 离线时仅暂停对应隧道并保留其 remoteN 槽位，重连时直接复用；用户可手动解绑。
 *   2. manual / legacy（兼容模式）：自建单节点或旧版中继无会话 Cookie 回退，保持单 hostId 运行。
 *   3. local（纯局域网模式）：未登录账号，仅运行本地回环 E2EE 代理。
 */
import os from 'node:os'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DEFAULTS, expandHome } from './core/config.mjs'
import { KeyRing, keyRingPath } from './core/keys.mjs'
import { SessionStore } from './core/sessions.mjs'
import { Upstream } from './core/upstream.mjs'
import { ConnectPassword } from './core/password.mjs'
import { CredentialStore } from './core/credentials.mjs'
import { createEdge } from './core/proxy.mjs'
import { createAgentBridge } from './core/agent-bridge.mjs'
import { writeHermesBasicAuthConfig } from './core/hermes-bridge.mjs'
import { createVirtualScreenService } from './core/virtual-screen.mjs'
import { createHostScreenService } from './core/host-screen.mjs'
import { createGatewayAgent } from './core/gateway-agent.mjs'
import { collectLanEndpoints } from './core/lan-direct.mjs'
import { writeJsonAtomic } from './core/util.mjs'
import {
  AGENT_LABELS,
  AGENT_TYPES,
  DEFAULT_GATEWAY_URL,
  clearIdentity,
  configureManualRelay,
  deleteAgentRemote,
  enrollAgentRemote,
  ensureHomeDirs,
  importSessionCookie,
  isAccountModeIdentity,
  listAccountHosts,
  loadIdentity,
  loginWithGitHub,
  loginWithPassword,
  normalizeAgentType,
  publicIdentityView,
  registerAccount,
  sendEmailCode,
} from './auth.mjs'

const MAX_LOG_ENTRIES = 250
const DEFAULT_LOCAL_PORT = 44698
const DEFAULT_HOST_SCREEN = Object.freeze({ enabled: false, fps: 30, bitrateKbps: 10_000, display: '' })

function normalizeHostScreenSettings(value, previous = DEFAULT_HOST_SCREEN) {
  const next = value && typeof value === 'object' ? value : {}
  const num = (raw, fallback, min, max) => {
    const parsed = Number(raw)
    return Number.isFinite(parsed) ? Math.max(min, Math.min(max, parsed)) : fallback
  }
  return {
    enabled: next.enabled !== undefined ? next.enabled === true : Boolean(previous?.enabled),
    fps: num(next.fps, Number(previous?.fps) || 30, 5, 60),
    bitrateKbps: num(next.bitrateKbps, Number(previous?.bitrateKbps) || 10_000, 500, 20_000),
    display: String(next.display !== undefined ? next.display : (previous?.display || '')).trim(),
  }
}

function normalizeDisabledAgents(value) {
  if (!Array.isArray(value)) return []
  return [...new Set(value.map((item) => normalizeAgentType(item)).filter(Boolean))]
}

function readSettingsFile(homeDir) {
  const file = join(homeDir, 'config.json')
  try {
    if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
  } catch {}
  return {}
}

function formatEndpointUrl(ep) {
  if (!ep || typeof ep !== 'object') return ''
  const proto = ep.proto === 'https' ? 'https' : 'http'
  const host = ep.family === 6 ? `[${ep.ip}]` : ep.ip
  return `${proto}://${host}:${ep.port}`
}

function readJsonFile(file) {
  try {
    if (file && existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
  } catch {}
  return null
}

function buildEffectiveConfig(homeDir, identity, rawSettings = {}, overrides = {}) {
  const cfg = structuredClone(DEFAULTS)
  cfg.home = homeDir
  cfg.stateDir = overrides.stateDir || join(homeDir, 'state')
  cfg.logs = { ...cfg.logs, dir: join(homeDir, 'logs') }
  cfg.listen = {
    host: '127.0.0.1',
    port: overrides.listenPort !== undefined ? Number(overrides.listenPort) : (Number(rawSettings.localPort) || DEFAULT_LOCAL_PORT),
  }
  cfg.public = { ...cfg.public, mode: 'none' }
  cfg.e2e = {
    ...cfg.e2e,
    enabled: true,
    strict: rawSettings.e2eStrict !== false,
    accountTicketSecret: String(overrides.accountTicketSecret ?? identity?.accountTicketSecret ?? rawSettings.accountTicketSecret ?? '').trim(),
  }
  cfg.upstream = {
    ...cfg.upstream,
    mode: rawSettings.dshPort ? 'fixed' : 'auto',
    port: rawSettings.dshPort ? Number(rawSettings.dshPort) : null,
    log: rawSettings.dshLog ? expandHome(rawSettings.dshLog) : null,
    logs: (cfg.upstream.logs || []).map((p) => expandHome(p)),
  }
  return cfg
}

function isAgentOnlineFromCaps(agentType, caps) {
  if (!caps) return false
  if (agentType === 'dsh') return Boolean(caps.dsh?.available)
  if (agentType === 'antigravity') return Boolean(caps.antigravity?.running ?? caps.antigravity?.available)
  if (agentType === 'codex') return Boolean(caps.codex?.running)
  if (agentType === 'hermes') return Boolean(caps.hermes?.running)
  return false
}

export class AcdRemoteRuntime extends EventEmitter {
  constructor({
    homeDir = join(os.homedir(), '.acd-remote'),
    localPort = null,
    lanPort = null,
    logger = null,
    identityStore = null,
    openExternal = null,
    virtualScreenRoot = null,
    hostScreenRoot = null,
    agentBridgeOptions = null,
  } = {}) {
    super()
    this.homeDir = expandHome(homeDir)
    ensureHomeDirs(this.homeDir)
    this.identityStore = identityStore
    this.openExternal = openExternal
    this.virtualScreenRoot = virtualScreenRoot
    this.hostScreenRoot = hostScreenRoot
    this.agentBridgeOptions = agentBridgeOptions && typeof agentBridgeOptions === 'object' ? agentBridgeOptions : null
    this.virtualScreen = null
    this.hostScreen = null
    this.hostScreenTarget = null
    this.githubLoginAbortController = null
    this.externalLogger = logger
    this.logs = []
    this.settings = this.#loadSettings({ localPort, lanPort })
    this.identity = loadIdentity(this.homeDir, this.identityStore)
    this.running = false
    this.starting = false
    this.lastError = ''
    this.startedAt = 0

    this.keys = null
    this.sessions = null
    this.password = null
    this.credentials = null
    this.upstream = null
    this.agentBridge = null
    this.edge = null
    this.gatewayAgent = null
    this.agentSlots = new Map()
    this.agentEnrollErrors = new Map()
    this.reconcileChain = Promise.resolve()
    this.boundLocalPort = this.settings.localPort
    this.lastCapabilities = null
    this.probeTimer = null
    this.statusTimer = null

    this.logAdapter = {
      info: (...args) => this.#pushLog('info', args),
      log: (...args) => this.#pushLog('info', args),
      warn: (...args) => this.#pushLog('warn', args),
      error: (...args) => this.#pushLog('error', args),
    }

    // 初始化只读凭据对象，供未启动时也能设置连接密码
    this.password = new ConnectPassword({
      stateDir: join(this.homeDir, 'state'),
      logger: this.logAdapter,
    })
  }

  #isLegacySingleMode() {
    const id = this.identity
    if (!id) return false
    if (id.authKind === 'manual' || id.kind === 'manual') return true
    const hasSingleCred = Boolean(String(id.hostId || '').trim() && String(id.secret || '').trim())
    const hasSession = Boolean(String(id.sessionCookie || '').trim())
    const hasRemotes = Boolean(id.remotes && Object.keys(id.remotes).length > 0)
    return hasSingleCred && !hasSession && !hasRemotes
  }

  #isMultiAgentAccountMode() {
    return Boolean(this.identity && isAccountModeIdentity(this.identity) && !this.#isLegacySingleMode())
  }

  #agentStateDir(agentType) {
    return join(this.homeDir, 'state', 'agents', agentType)
  }

  #agentStatusPath(agentType) {
    return join(this.#agentStateDir(agentType), 'gateway-agent-status.json')
  }

  #loadSettings(overrides = {}) {
    const raw = readSettingsFile(this.homeDir)
    const acd = raw.acd || {}
    return {
      localPort: Number(overrides.localPort ?? acd.localPort ?? raw.listen?.port ?? DEFAULT_LOCAL_PORT),
      lanPort: Number(overrides.lanPort ?? acd.lanPort ?? 0),
      lanDirect: acd.lanDirect !== false,
      e2eStrict: raw.e2e?.strict !== false,
      autoStartRelay: acd.autoStartRelay !== false,
      dshLog: acd.dshLog || '',
      dshPort: acd.dshPort ? Number(acd.dshPort) : 0,
      hermesHome: acd.hermesHome || '',
      hermesPort: acd.hermesPort ? Number(acd.hermesPort) : 0,
      gatewayUrl: acd.gatewayUrl || DEFAULT_GATEWAY_URL,
      disabledAgents: normalizeDisabledAgents(acd.disabledAgents),
      hostScreen: normalizeHostScreenSettings(acd.hostScreen || raw.hostScreen),
    }
  }

  #saveSettings() {
    const file = join(this.homeDir, 'config.json')
    writeJsonAtomic(file, {
      version: 1,
      home: this.homeDir,
      listen: { host: '127.0.0.1', port: this.settings.localPort },
      e2e: { enabled: true, strict: this.settings.e2eStrict },
      acd: {
        localPort: this.settings.localPort,
        lanPort: this.settings.lanPort,
        lanDirect: this.settings.lanDirect,
        autoStartRelay: this.settings.autoStartRelay,
        dshLog: this.settings.dshLog,
        dshPort: this.settings.dshPort,
        hermesHome: this.settings.hermesHome,
        hermesPort: this.settings.hermesPort,
        gatewayUrl: this.settings.gatewayUrl,
        disabledAgents: normalizeDisabledAgents(this.settings.disabledAgents),
        hostScreen: normalizeHostScreenSettings(this.settings.hostScreen, this.settings.hostScreen),
      },
    })
  }

  #pushLog(level, args) {
    const text = args.map((item) => {
      if (typeof item === 'string') return item
      if (item instanceof Error) return item.message
      try { return JSON.stringify(item) } catch { return String(item) }
    }).join(' ')
    const entry = { ts: Date.now(), level, message: text.slice(0, 600) }
    this.logs.push(entry)
    if (this.logs.length > MAX_LOG_ENTRIES) this.logs.shift()
    this.emit('log', entry)
    this.externalLogger?.[level]?.(text)
  }

  #emitSnapshot() {
    this.emit('status', this.getStatus())
  }

  #createBridge() {
    return createAgentBridge({
      dshAvailable: () => Boolean(this.upstream?.ready),
      hermesHome: this.settings.hermesHome,
      hermesPort: this.settings.hermesPort,
      screenCapabilities: () => ({
        hostScreen: Boolean(this.hostScreenTarget),
        hostScreenEnabled: Boolean(this.hostScreen?.getSnapshot?.()?.enabled),
        virtualScreen: Boolean(this.virtualScreen),
      }),
      logger: this.logAdapter,
      ...(this.agentBridgeOptions || {}),
    })
  }

  async #probeAgents() {
    const bridge = this.agentBridge || this.#createBridge()
    const ownBridge = !this.agentBridge
    try {
      const [agy, codex, hermes, virtualScreen] = await Promise.all([
        bridge.discoverAntigravity('antigravity', { allowLaunch: false }).catch(() => null),
        bridge.probeCodexStatus().catch(() => ({ available: false, running: false, transportMode: 'UNAVAILABLE', daemonReused: false })),
        bridge.probeHermesStatus().catch(() => ({
          available: false,
          running: false,
          transportMode: 'UNAVAILABLE',
          apiOrigin: '',
          hermesHome: '',
          codeVersion: '',
          authMode: 'basic',
          authConfigured: false,
          username: '',
        })),
        this.virtualScreen ? this.virtualScreen.refresh().catch(() => null) : Promise.resolve(null),
      ])
      this.lastCapabilities = {
        checkedAt: Date.now(),
        platform: process.platform,
        home: os.homedir(),
        ptyMode: process.platform === 'win32' ? 'pipe' : 'pty',
        dsh: {
          available: Boolean(this.upstream?.ready),
          port: this.upstream?.info?.port || null,
          host: this.upstream?.info?.host || '127.0.0.1',
          lastError: this.upstream?.info?.lastError || '',
        },
        antigravity: {
          available: Boolean(agy),
          running: Boolean(agy),
          transportMode: agy?.transportMode || 'UNAVAILABLE',
          lsVersion: agy?.lsVersion || '',
          httpPort: agy?.httpPort || 0,
        },
        codex: {
          available: Boolean(codex?.available),
          running: Boolean(codex?.running),
          desktopRunning: Boolean(codex?.desktopRunning),
          daemonRunning: Boolean(codex?.daemonRunning),
          installed: Boolean(codex?.installed),
          transportMode: codex?.transportMode || 'UNAVAILABLE',
          daemonReused: Boolean(codex?.daemonReused),
        },
        hermes: {
          available: Boolean(hermes?.available),
          running: Boolean(hermes?.running),
          transportMode: hermes?.transportMode || 'UNAVAILABLE',
          apiOrigin: hermes?.apiOrigin || '',
          hermesHome: hermes?.hermesHome || '',
          codeVersion: hermes?.codeVersion || '',
          authMode: 'basic',
          authConfigured: Boolean(hermes?.authConfigured),
          username: hermes?.username || '',
        },
        virtualScreen,
      }
      return this.lastCapabilities
    } finally {
      if (ownBridge) bridge.close()
    }
  }

  async #startAgentSlot(agentType, remote) {
    const existing = this.agentSlots.get(agentType)
    if (existing && existing.hostId === remote.hostId && existing.secret === remote.secret) {
      return existing
    }
    if (existing) {
      await this.#stopAgentSlot(agentType)
    }
    const agentStateDir = this.#agentStateDir(agentType)
    mkdirSync(agentStateDir, { recursive: true })
    const statusPath = this.#agentStatusPath(agentType)
    const keys = new KeyRing({
      statePath: keyRingPath(agentStateDir),
      logger: this.logAdapter,
      relayRotateHours: DEFAULTS.e2e.relayKeyRotateHours,
      tunnelId: remote.hostId,
      readLegacyIdentity: false,
    })
    const sessions = new SessionStore({
      ttlHours: DEFAULTS.e2e.sessionTtlHours,
      logger: this.logAdapter,
    })
    const ticketSecret = String(remote.accountTicketSecret || this.identity?.accountTicketSecret || '').trim()
    const edgeConfig = buildEffectiveConfig(this.homeDir, this.identity, this.settings, {
      stateDir: agentStateDir,
      listenPort: 0,
      accountTicketSecret: ticketSecret,
    })
    const edge = createEdge({
      config: edgeConfig,
      keys,
      sessions,
      upstream: this.upstream,
      logger: this.logAdapter,
      connectPassword: this.password,
      credentials: this.credentials,
      agentBridge: this.agentBridge,
      closeAgentBridge: false,
      agentType,
      ensureVirtualScreenGateway: () => this.virtualScreen?.ensureReady({ timeoutMs: 60_000 }),
      hostScreenTarget: this.hostScreenTarget,
      hostScreenToken: this.hostScreenTarget?.token || '',
    })
    const addr = await edge.listen()
    const localPort = typeof addr === 'object' && addr ? addr.port : 0
    const gatewayAgent = createGatewayAgent({
      gatewayUrl: this.identity.gatewayUrl,
      hostId: remote.hostId,
      secret: remote.secret,
      localHost: '127.0.0.1',
      localPort,
      agentType,
      capabilities: [agentType],
      e2eStrict: this.settings.e2eStrict,
      lanDirect: this.settings.lanDirect,
      lanPort: 0,
      configPath: join(this.homeDir, 'config.json'),
      statusPath,
      logger: this.logAdapter,
    })
    gatewayAgent.start()
    const slot = {
      agentType,
      hostId: remote.hostId,
      secret: remote.secret,
      localPort,
      keys,
      sessions,
      edge,
      gatewayAgent,
      statusPath,
    }
    this.agentSlots.set(agentType, slot)
    this.logAdapter.info(`[acdRemote:${agentType}] 已启动专属通道 hostId=${remote.hostId} local=127.0.0.1:${localPort}`)
    return slot
  }

  async #stopAgentSlot(agentType, { silent = false } = {}) {
    const slot = this.agentSlots.get(agentType)
    if (!slot) return
    this.agentSlots.delete(agentType)
    try { slot.gatewayAgent?.stop?.() } catch {}
    try { slot.sessions?.close?.() } catch {}
    try { await slot.edge?.close?.() } catch {}
    if (!silent) {
      this.logAdapter.info(`[acdRemote:${agentType}] 已暂停专属通道（保留节点 ${slot.hostId} 以便重连复用）`)
    }
  }

  async #stopAllAgentSlots() {
    const types = [...this.agentSlots.keys()]
    await Promise.all(types.map((t) => this.#stopAgentSlot(t, { silent: true })))
  }

  #reconcileAgentRemotes(caps) {
    const run = async () => {
      if (!this.running || !this.#isMultiAgentAccountMode()) return
      for (const agentType of AGENT_TYPES) {
        if (!this.running || !this.#isMultiAgentAccountMode()) return
        const online = isAgentOnlineFromCaps(agentType, caps)
        const disabled = this.settings.disabledAgents.includes(agentType)
        if (!online || disabled) {
          if (this.agentSlots.has(agentType)) {
            await this.#stopAgentSlot(agentType)
          }
          continue
        }
        let remote = this.identity?.remotes?.[agentType] || null
        if (!remote) {
          if (!this.identity?.sessionCookie) {
            this.agentEnrollErrors.set(agentType, '当前登录状态缺少账号会话，请重新登录后再分配节点')
            continue
          }
          try {
            const enrolled = await enrollAgentRemote({
              homeDir: this.homeDir,
              identity: this.identity,
              agentType,
              deviceName: this.identity.deviceName,
              identityStore: this.identityStore,
            })
            this.identity = enrolled.identity
            remote = enrolled.remote
            this.agentEnrollErrors.delete(agentType)
            this.logAdapter.info(
              `[acdRemote:${agentType}] 检测到 ${AGENT_LABELS[agentType]} 在线，已${enrolled.created ? '分配' : '复用'}节点 hostId=${remote.hostId}`,
            )
          } catch (err) {
            const message = String(err?.message || err)
            this.agentEnrollErrors.set(agentType, message)
            this.logAdapter.warn(`[acdRemote:${agentType}] 分配 remote 失败: ${message}`)
            continue
          }
        } else {
          this.agentEnrollErrors.delete(agentType)
        }
        try {
          await this.#startAgentSlot(agentType, remote)
        } catch (err) {
          const message = String(err?.message || err)
          this.agentEnrollErrors.set(agentType, message)
          this.logAdapter.warn(`[acdRemote:${agentType}] 启动通道失败: ${message}`)
        }
      }
    }
    this.reconcileChain = this.reconcileChain.then(run, run)
    return this.reconcileChain
  }

  #readAgentStatusFile() {
    return readJsonFile(join(this.homeDir, 'state', 'gateway-agent-status.json'))
  }

  #buildRemoteStatuses(caps) {
    const isMulti = this.#isMultiAgentAccountMode()
    const id = this.identity
    const remotesOut = {}
    let activeCount = 0
    let connectedCount = 0
    let assignedCount = 0
    let totalFailover = 0
    let totalReconnects = 0
    let anyAuthError = ''
    let anyLastError = ''

    for (const agentType of AGENT_TYPES) {
      const online = isAgentOnlineFromCaps(agentType, caps)
      const disabled = this.settings.disabledAgents.includes(agentType)
      const saved = isMulti ? (id?.remotes?.[agentType] || null) : null
      const slot = isMulti ? (this.agentSlots.get(agentType) || null) : null
      const stFile = saved ? readJsonFile(this.#agentStatusPath(agentType)) : null
      const enrollError = this.agentEnrollErrors.get(agentType) || ''
      const lanes = slot
        ? (stFile?.lanes || { rt: 'connecting', bulk: 'connecting', media: 'connecting' })
        : { rt: 'stopped', bulk: 'stopped', media: 'stopped' }
      const lanPort = Number(stFile?.lanPort || 0)
      const lanEndpoints = slot && lanPort > 0 ? collectLanEndpoints(lanPort) : []
      const failoverCount = Number(stFile?.failoverCount || 0)
      const reconnects = Number(stFile?.reconnects || 0)
      const authError = stFile?.authError || ''
      const lastError = stFile?.lastError || ''
      const state = slot
        ? (stFile?.state || 'connecting')
        : enrollError
          ? 'error'
          : saved
            ? (disabled ? 'paused' : 'paused')
            : (online ? (disabled ? 'disabled' : 'pending') : 'unassigned')

      if (saved) assignedCount += 1
      if (slot) {
        activeCount += 1
        if (lanes.rt === 'connected' || state === 'connected') connectedCount += 1
      }
      totalFailover += failoverCount
      totalReconnects += reconnects
      if (!anyAuthError && authError) anyAuthError = authError
      if (!anyLastError && (lastError || enrollError)) anyLastError = lastError || enrollError

      remotesOut[agentType] = {
        agentType,
        label: AGENT_LABELS[agentType],
        online,
        assigned: Boolean(saved),
        active: Boolean(slot),
        disabled,
        hostId: saved?.hostId || '',
        publicUrl: saved?.publicUrl || (saved?.hostId && id?.gatewayUrl ? `${id.gatewayUrl.replace(/\/+$/u, '')}/${saved.hostId}` : ''),
        deviceName: saved?.deviceName || '',
        localPort: slot?.localPort || 0,
        lanPort,
        lanEndpoints,
        fingerprint: slot?.keys?.fingerprint?.() || '',
        state,
        activeGatewayUrl: stFile?.gatewayUrl || id?.gatewayUrl || this.settings.gatewayUrl,
        lanes,
        failoverCount,
        reconnects,
        authError,
        lastError,
        error: enrollError,
      }
    }

    return {
      remotes: remotesOut,
      activeCount,
      connectedCount,
      assignedCount,
      totalFailover,
      totalReconnects,
      anyAuthError,
      anyLastError,
    }
  }

  getStatus() {
    const id = this.identity
    const caps = this.lastCapabilities || {
      checkedAt: 0,
      platform: process.platform,
      home: os.homedir(),
      ptyMode: process.platform === 'win32' ? 'pipe' : 'pty',
      dsh: { available: false, port: null, host: '127.0.0.1', lastError: '' },
      antigravity: { available: false, running: false, transportMode: 'UNAVAILABLE', lsVersion: '', httpPort: 0 },
      codex: {
        available: false,
        running: false,
        desktopRunning: false,
        daemonRunning: false,
        installed: false,
        transportMode: 'UNAVAILABLE',
        daemonReused: false,
      },
      hermes: { available: false, running: false, transportMode: 'UNAVAILABLE', apiOrigin: '', hermesHome: '', codeVersion: '', authMode: 'basic', authConfigured: false, username: '' },
      virtualScreen: null,
    }
    const isMulti = this.#isMultiAgentAccountMode()
    const isLegacySingle = this.#isLegacySingleMode()
    const fingerprint = this.keys ? this.keys.fingerprint() : ''
    const activePsk = this.keys?.activePsk?.() || null
    const primaryAgentStatus = this.#readAgentStatusFile()
    const primaryLanPort = Number(primaryAgentStatus?.lanPort || this.settings.lanPort || 0)
    const primaryLanEndpoints = primaryLanPort > 0 ? collectLanEndpoints(primaryLanPort) : []
    const multiSummary = this.#buildRemoteStatuses(caps)

    let relay
    if (isMulti) {
      const aggLanes = { rt: 'stopped', bulk: 'stopped', media: 'stopped' }
      for (const name of ['rt', 'bulk', 'media']) {
        const states = AGENT_TYPES.map((t) => multiSummary.remotes[t]).filter((r) => r.active).map((r) => r.lanes[name])
        if (states.includes('connected')) aggLanes[name] = 'connected'
        else if (states.includes('connecting') || states.includes('reconnecting')) aggLanes[name] = 'reconnecting'
        else if (states.length > 0) aggLanes[name] = states[0] || 'stopped'
      }
      const relayState = !this.running
        ? 'stopped'
        : multiSummary.connectedCount > 0
          ? 'connected'
          : multiSummary.activeCount > 0
            ? 'connecting'
            : multiSummary.anyLastError
              ? 'error'
              : 'waiting_agents'
      const firstActive = AGENT_TYPES.map((t) => multiSummary.remotes[t]).find((r) => r.active)
      const firstAssigned = AGENT_TYPES.map((t) => multiSummary.remotes[t]).find((r) => r.assigned)
      relay = {
        mode: 'multi',
        state: relayState,
        activeGatewayUrl: firstActive?.activeGatewayUrl || id?.gatewayUrl || this.settings.gatewayUrl,
        lanes: aggLanes,
        failoverCount: multiSummary.totalFailover,
        reconnects: multiSummary.totalReconnects,
        authError: multiSummary.anyAuthError,
        lastError: multiSummary.anyLastError,
        lanPort: firstActive?.lanPort || primaryLanPort,
        lanEndpoints: firstActive?.lanEndpoints?.length ? firstActive.lanEndpoints : primaryLanEndpoints,
        publicEntryUrl: firstActive?.publicUrl || firstAssigned?.publicUrl || '',
        manualLanUrl: primaryLanEndpoints.length > 0 ? formatEndpointUrl(primaryLanEndpoints[0]) : `http://127.0.0.1:${this.boundLocalPort}`,
        activeCount: multiSummary.activeCount,
        connectedCount: multiSummary.connectedCount,
        assignedCount: multiSummary.assignedCount,
        remotes: multiSummary.remotes,
      }
    } else {
      relay = {
        mode: isLegacySingle ? 'single' : 'local',
        state: this.running ? (primaryAgentStatus?.state || (isLegacySingle ? 'connecting' : 'local')) : 'stopped',
        activeGatewayUrl: primaryAgentStatus?.activeGatewayUrl || id?.gatewayUrl || this.settings.gatewayUrl,
        lanes: primaryAgentStatus?.lanes || { rt: 'stopped', media: 'stopped', bulk: 'stopped' },
        failoverCount: Number(primaryAgentStatus?.failoverCount || 0),
        reconnects: Number(primaryAgentStatus?.reconnects || 0),
        authError: primaryAgentStatus?.authError || '',
        lastError: primaryAgentStatus?.lastError || '',
        lanPort: primaryLanPort,
        lanEndpoints: primaryLanEndpoints,
        publicEntryUrl: id?.gatewayUrl && id?.hostId ? `${id.gatewayUrl.replace(/\/+$/u, '')}/${id.hostId}` : '',
        manualLanUrl: primaryLanEndpoints.length > 0 ? formatEndpointUrl(primaryLanEndpoints[0]) : `http://127.0.0.1:${this.boundLocalPort}`,
        activeCount: isLegacySingle && this.running ? 1 : 0,
        connectedCount: isLegacySingle && this.running && primaryAgentStatus?.lanes?.rt === 'connected' ? 1 : 0,
        assignedCount: isLegacySingle ? 1 : 0,
        remotes: multiSummary.remotes,
      }
    }

    return {
      running: this.running,
      starting: this.starting,
      startedAt: this.startedAt,
      platform: process.platform,
      hostname: os.hostname(),
      nodeVersion: process.version,
      homeDir: this.homeDir,
      localPort: this.boundLocalPort,
      lastError: this.lastError,
      virtualScreen: caps.virtualScreen || this.virtualScreen?.getSnapshot() || null,
      hostScreen: this.hostScreen?.getSnapshot?.() || null,
      settings: { ...this.settings, disabledAgents: [...this.settings.disabledAgents] },
      account: publicIdentityView(id),
      security: {
        e2eStrict: this.settings.e2eStrict,
        fingerprint,
        pskKid: activePsk?.kid || '',
        hasConnectPassword: Boolean(this.password?.enabled?.()),
      },
      relay,
      agents: caps,
    }
  }

  async start() {
    if (this.running || this.starting) return this.getStatus()
    this.starting = true
    this.lastError = ''
    this.#emitSnapshot()

    try {
      // 零外部依赖桌面模式默认关闭 werift WebRTC，避免无意义告警
      if (!process.env.DSH_REMOTE_WEBRTC) process.env.DSH_REMOTE_WEBRTC = '0'

      this.identity = loadIdentity(this.homeDir, this.identityStore)
      const config = buildEffectiveConfig(this.homeDir, this.identity, this.settings)
      const stateDir = config.stateDir
      this.keys = new KeyRing({
        statePath: keyRingPath(stateDir),
        logger: this.logAdapter,
        relayRotateHours: config.e2e.relayKeyRotateHours,
        readLegacyIdentity: !this.#isMultiAgentAccountMode(),
      })
      if (this.#isLegacySingleMode() && this.identity?.hostId) {
        this.keys.adoptTunnelId(this.identity.hostId)
      }
      this.sessions = new SessionStore({
        ttlHours: config.e2e.sessionTtlHours,
        logger: this.logAdapter,
      })
      this.password = new ConnectPassword({
        stateDir,
        logger: this.logAdapter,
      })
      this.credentials = new CredentialStore({
        stateDir,
        logger: this.logAdapter,
      })
      this.upstream = new Upstream({ config, logger: this.logAdapter })
      this.agentBridge = this.#createBridge()
      this.virtualScreen = createVirtualScreenService({
        homeDir: this.homeDir,
        moduleRoot: this.virtualScreenRoot || undefined,
        gatewayUrl: `http://${config.gateway.host}:${config.gateway.port}`,
        adminToken: config.gateway.adminToken || '',
        logger: this.logAdapter,
      })
      this.hostScreen = createHostScreenService({
        homeDir: this.homeDir,
        moduleRoot: this.hostScreenRoot || undefined,
        logger: this.logAdapter,
        getSettings: () => ({ hostScreen: { ...this.settings.hostScreen } }),
        saveSettings: async (patch) => {
          this.settings.hostScreen = normalizeHostScreenSettings(patch?.hostScreen, this.settings.hostScreen)
          this.#saveSettings()
          this.#emitSnapshot()
        },
      })
      try {
        this.hostScreenTarget = await this.hostScreen.start()
      } catch (err) {
        this.hostScreenTarget = null
        this.logAdapter.warn(`[acdRemote] 内置主屏幕模块初始化失败: ${String(err?.message || err)}`)
      }
      this.edge = createEdge({
        config,
        keys: this.keys,
        sessions: this.sessions,
        upstream: this.upstream,
        logger: this.logAdapter,
        connectPassword: this.password,
        credentials: this.credentials,
        agentBridge: this.agentBridge,
        closeAgentBridge: false,
        ensureVirtualScreenGateway: () => this.virtualScreen?.ensureReady({ timeoutMs: 60_000 }),
        hostScreenTarget: this.hostScreenTarget,
        hostScreenToken: this.hostScreenTarget?.token || '',
      })

      await this.upstream.start()
      let addr
      try {
        addr = await this.edge.listen()
      } catch (err) {
        if (err?.code === 'EADDRINUSE' && config.listen.port !== 0) {
          this.logAdapter.warn(`本地端口 ${config.listen.port} 已被占用，自动切换空闲端口`)
          config.listen.port = 0
          addr = await this.edge.listen()
        } else {
          throw err
        }
      }
      this.boundLocalPort = typeof addr === 'object' && addr ? addr.port : config.listen.port
      this.logAdapter.info(`[acdRemote] 本地统一 E2EE 代理已启动 127.0.0.1:${this.boundLocalPort}`)

      this.running = true
      this.startedAt = Date.now()
      const caps = await this.#probeAgents()

      if (this.#isMultiAgentAccountMode()) {
        this.logAdapter.info('[acdRemote] 账号会话已就绪，正在按本机在线 Agent 动态分配与挂载专属 remote…')
        await this.#reconcileAgentRemotes(caps)
      } else if (this.#isLegacySingleMode() && this.identity?.gatewayUrl && this.identity?.hostId && this.identity?.secret) {
        this.gatewayAgent = createGatewayAgent({
          gatewayUrl: this.identity.gatewayUrl,
          hostId: this.identity.hostId,
          secret: this.identity.secret,
          localHost: '127.0.0.1',
          localPort: this.boundLocalPort,
          e2eStrict: this.settings.e2eStrict,
          lanDirect: this.settings.lanDirect,
          lanPort: this.settings.lanPort,
          configPath: join(this.homeDir, 'config.json'),
          statusPath: join(this.homeDir, 'state', 'gateway-agent-status.json'),
          logger: this.logAdapter,
        })
        this.gatewayAgent.start()
        this.logAdapter.info(`[acdRemote] 单节点中继通道已启动 hostId=${this.identity.hostId} -> ${this.identity.gatewayUrl}`)
      } else {
        this.logAdapter.warn('[acdRemote] 尚未登录 QuayRemote 账号，当前仅开启本地回环代理')
      }

      this.probeTimer = setInterval(() => {
        void this.#probeAgents()
          .then((nextCaps) => this.#reconcileAgentRemotes(nextCaps))
          .then(() => this.#emitSnapshot())
      }, 15_000)
      this.probeTimer.unref?.()

      this.statusTimer = setInterval(() => {
        this.#emitSnapshot()
      }, 2_000)
      this.statusTimer.unref?.()

      return this.getStatus()
    } catch (err) {
      this.lastError = String(err?.message || err)
      this.logAdapter.error(`[acdRemote] 启动失败: ${this.lastError}`)
      await this.stop()
      throw err
    } finally {
      this.starting = false
      this.#emitSnapshot()
    }
  }

  async stop() {
    if (this.probeTimer) { clearInterval(this.probeTimer); this.probeTimer = null }
    if (this.statusTimer) { clearInterval(this.statusTimer); this.statusTimer = null }
    this.running = false
    await this.#stopAllAgentSlots()
    try { this.gatewayAgent?.stop?.() } catch {}
    this.gatewayAgent = null
    try { this.upstream?.stop?.() } catch {}
    this.upstream = null
    try { this.sessions?.close?.() } catch {}
    this.sessions = null
    if (this.edge) {
      try { await this.edge.close() } catch {}
      this.edge = null
    }
    try { this.agentBridge?.close?.() } catch {}
    this.agentBridge = null
    try { await this.hostScreen?.shutdown?.() } catch {}
    this.hostScreen = null
    this.hostScreenTarget = null
    this.logAdapter.info('[acdRemote] 聚合中继服务已停止')
    this.#emitSnapshot()
    return this.getStatus()
  }

  async restart() {
    await this.stop()
    return this.start()
  }

  async refreshProbes() {
    await this.upstream?.ensure?.().catch(() => {})
    const caps = await this.#probeAgents()
    await this.#reconcileAgentRemotes(caps)
    const status = this.getStatus()
    this.#emitSnapshot()
    return status
  }

  async bindAgentRemote(agentType) {
    const clean = normalizeAgentType(agentType)
    if (!clean) throw new Error(`不支持的 Agent 类型: ${agentType}`)
    this.settings.disabledAgents = this.settings.disabledAgents.filter((t) => t !== clean)
    this.#saveSettings()
    this.agentEnrollErrors.delete(clean)
    if (!this.running) {
      this.#emitSnapshot()
      return { ok: true, agentType: clean, online: false, assigned: Boolean(this.identity?.remotes?.[clean]), message: '已启用自动分配，启动中继后若检测到在线将自动分配', status: this.getStatus() }
    }
    const status = await this.refreshProbes()
    const info = status.relay?.remotes?.[clean]
    return {
      ok: true,
      agentType: clean,
      online: Boolean(info?.online),
      assigned: Boolean(info?.assigned),
      hostId: info?.hostId || '',
      message: info?.assigned
        ? (info.active ? `已连接 ${AGENT_LABELS[clean]} -> ${info.hostId}` : `已启用自动分配，检测到 ${AGENT_LABELS[clean]} 在线后自动挂载 ${info.hostId}`)
        : info?.error
          ? info.error
          : `已启用自动分配，未检测到在线的 ${AGENT_LABELS[clean]}，上线后将自动分配`,
      status,
    }
  }

  async unbindAgentRemote(agentType) {
    const clean = normalizeAgentType(agentType)
    if (!clean) throw new Error(`不支持的 Agent 类型: ${agentType}`)
    await this.#stopAgentSlot(clean, { silent: true })
    this.agentEnrollErrors.delete(clean)
    const result = await deleteAgentRemote({
      homeDir: this.homeDir,
      identity: this.identity,
      agentType: clean,
      identityStore: this.identityStore,
    })
    if (result.identity !== undefined) this.identity = result.identity
    if (!this.settings.disabledAgents.includes(clean)) {
      this.settings.disabledAgents = [...this.settings.disabledAgents, clean]
      this.#saveSettings()
    }
    this.logAdapter.info(`[acdRemote:${clean}] 已解绑节点${result.hostId ? ` ${result.hostId}` : ''}${result.serverWarning ? `（${result.serverWarning}）` : ''}`)
    const status = this.getStatus()
    this.#emitSnapshot()
    return {
      ok: true,
      agentType: clean,
      removed: result.removed,
      hostId: result.hostId,
      serverDeleted: result.serverDeleted,
      serverWarning: result.serverWarning,
      status,
    }
  }

  async syncAccountHosts() {
    if (!this.identity?.sessionCookie) {
      throw new Error('当前登录状态不包含账号会话，无法查询远端设备列表')
    }
    return listAccountHosts({ identity: this.identity })
  }

  async ensureVirtualScreen({ timeoutMs = 60_000 } = {}) {
    if (!this.virtualScreen) throw new Error('虚拟屏服务尚未初始化，请先启动中继')
    const snapshot = await this.virtualScreen.ensureReady({ timeoutMs })
    this.lastCapabilities = {
      ...(this.lastCapabilities || {}),
      virtualScreen: snapshot,
    }
    this.#emitSnapshot()
    return this.getStatus()
  }

  async setHostScreenConfig(patch = {}) {
    if (!this.hostScreen || !this.hostScreenTarget) throw new Error('内置主屏幕模块尚未初始化，请先启动中继')
    await this.hostScreen.setConfig(patch)
    this.#emitSnapshot()
    return this.getStatus()
  }

  async runDiagnostics() {
    const caps = await this.#probeAgents()
    const status = this.getStatus()
    const remotes = status.relay?.remotes || {}
    const formatRemote = (type) => {
      const r = remotes[type]
      if (!r?.assigned) return ''
      return r.active ? ` · remote=${r.hostId} (${r.lanes?.rt || r.state})` : ` · 保留节点=${r.hostId}`
    }
    const checks = [
      {
        id: 'dsh',
        name: 'DSH Web 上游',
        ok: Boolean(caps.dsh.available),
        detail: caps.dsh.available
          ? `已自动挂载 ${caps.dsh.host}:${caps.dsh.port}${formatRemote('dsh')}`
          : (caps.dsh.lastError || `未检测到运行中的 dsh web（不影响其他 Agent 独立分配）${formatRemote('dsh')}`),
      },
      {
        id: 'antigravity',
        name: 'Antigravity Desktop Hub',
        ok: Boolean(caps.antigravity.available),
        detail: caps.antigravity.available
          ? `在线 · ${caps.antigravity.transportMode} (v${caps.antigravity.lsVersion || 'unknown'})${formatRemote('antigravity')}`
          : `未检测到运行中的 language_server（打开 Antigravity 桌面版后自动分配 remote）${formatRemote('antigravity')}`,
      },
      {
        id: 'codex',
        name: 'Codex 共享守护进程',
        ok: Boolean(caps.codex.running),
        detail: caps.codex.running
          ? `在线 · ${caps.codex.transportMode}${caps.codex.daemonReused ? '（复用运行中共享守护进程）' : ''}${formatRemote('codex')}`
          : caps.codex.available
            ? `未运行（已安装，启动后自动分配 remote）${formatRemote('codex')}`
            : '未检测到 codex CLI 或桌面应用',
      },
      {
        id: 'hermes',
        name: 'Hermes Agent 网关（账号密码认证）',
        ok: Boolean(caps.hermes?.running && caps.hermes?.authConfigured),
        detail: !caps.hermes?.running
          ? (caps.hermes?.available ? `未运行（启动后自动分配 remote）${formatRemote('hermes')}` : '未检测到运行中的 hermes gateway 或 CLI')
          : !caps.hermes?.authConfigured
            ? `运行中 · ${caps.hermes.transportMode}，但尚未设置 Hermes 账号密码${formatRemote('hermes')}`
            : `运行中 · ${caps.hermes.apiOrigin || caps.hermes.transportMode} · 账号 ${caps.hermes.username}${formatRemote('hermes')}`,
      },
      {
        id: 'relay',
        name: 'QuayRemote 中继通道',
        ok: Boolean(this.running && status.account?.loggedIn && (status.relay?.connectedCount > 0 || (status.relay?.mode === 'multi' && status.relay?.activeCount === 0))),
        detail: !status.account?.loggedIn
          ? '尚未登录 QuayRemote 账号'
          : status.relay?.mode === 'multi'
            ? (status.relay.activeCount > 0
              ? `按 Agent 独立通道运行中：${status.relay.connectedCount}/${status.relay.activeCount} 在线（共保留 ${status.relay.assignedCount} 个节点）`
              : `账号已登录，等待本机 Agent 上线后自动分配 remote（共保留 ${status.relay.assignedCount} 个节点）`)
            : `rt=${status.relay?.lanes?.rt || 'stopped'} · bulk=${status.relay?.lanes?.bulk || 'stopped'} · media=${status.relay?.lanes?.media || 'stopped'}`,
      },
    ]
    return { checkedAt: Date.now(), checks, allOk: checks.every((c) => c.ok) }
  }

  async #afterAuthSuccess(nextIdentity, logMessage) {
    this.identity = nextIdentity
    this.settings.gatewayUrl = this.identity.gatewayUrl
    this.settings.disabledAgents = []
    this.agentEnrollErrors.clear()
    this.#saveSettings()
    this.logAdapter.info(logMessage)
    if (this.running) return this.restart()
    return this.start()
  }

  async login(params) {
    const id = await loginWithPassword({ homeDir: this.homeDir, ...params, identityStore: this.identityStore })
    return this.#afterAuthSuccess(id, `[acdRemote] 账号登录成功 email=${id.email || ''}（将根据在线 Agent 自动分配 remote）`)
  }

  async sendCode(params) {
    return sendEmailCode(params)
  }

  async register(params) {
    const id = await registerAccount({ homeDir: this.homeDir, ...params, identityStore: this.identityStore })
    return this.#afterAuthSuccess(id, `[acdRemote] 注册成功 email=${id.email || ''}（将根据在线 Agent 自动分配 remote）`)
  }

  async importCookie(params) {
    const id = await importSessionCookie({ homeDir: this.homeDir, ...params, identityStore: this.identityStore })
    return this.#afterAuthSuccess(id, `[acdRemote] 会话 Cookie 校验成功 email=${id.email || ''}（将根据在线 Agent 自动分配 remote）`)
  }

  async loginWithGitHub(params = {}) {
    if (this.githubLoginAbortController) throw new Error('GitHub 登录正在进行中，请稍候')
    const controller = new AbortController()
    this.githubLoginAbortController = controller
    try {
      const id = await loginWithGitHub({
        homeDir: this.homeDir,
        ...params,
        identityStore: this.identityStore,
        openExternal: this.openExternal,
        signal: controller.signal,
      })
      const desc = id.sessionCookie
        ? `[acdRemote] GitHub 登录成功 email=${id.email || ''}（将根据在线 Agent 自动分配 remote）`
        : `[acdRemote] GitHub 登录成功（旧版中继兼容单节点）hostId=${id.hostId}`
      return await this.#afterAuthSuccess(id, desc)
    } finally {
      if (this.githubLoginAbortController === controller) this.githubLoginAbortController = null
    }
  }

  cancelGitHubLogin() {
    if (!this.githubLoginAbortController) return { ok: false, message: '当前没有进行中的 GitHub 登录' }
    this.githubLoginAbortController.abort()
    return { ok: true }
  }

  async configureManual(params) {
    const id = configureManualRelay({ homeDir: this.homeDir, ...params, identityStore: this.identityStore })
    return this.#afterAuthSuccess(id, `[acdRemote] 已保存自建中转配置 hostId=${id.hostId}`)
  }

  async logout() {
    await this.stop()
    clearIdentity(this.homeDir, this.identityStore)
    this.identity = null
    this.agentEnrollErrors.clear()
    this.settings.disabledAgents = []
    this.#saveSettings()
    this.logAdapter.info('[acdRemote] 已退出账号并清除本机设备凭据')
    this.#emitSnapshot()
    return this.getStatus()
  }

  async updateSettings(patch = {}) {
    if (patch.localPort !== undefined) this.settings.localPort = Math.max(0, Math.min(65535, Number(patch.localPort) || DEFAULT_LOCAL_PORT))
    if (patch.lanPort !== undefined) this.settings.lanPort = Math.max(0, Math.min(65535, Number(patch.lanPort) || 0))
    if (patch.lanDirect !== undefined) this.settings.lanDirect = Boolean(patch.lanDirect)
    if (patch.e2eStrict !== undefined) this.settings.e2eStrict = Boolean(patch.e2eStrict)
    if (patch.autoStartRelay !== undefined) this.settings.autoStartRelay = Boolean(patch.autoStartRelay)
    if (patch.dshLog !== undefined) this.settings.dshLog = String(patch.dshLog || '').trim()
    if (patch.dshPort !== undefined) this.settings.dshPort = Math.max(0, Math.min(65535, Number(patch.dshPort) || 0))
    if (patch.hermesHome !== undefined) this.settings.hermesHome = String(patch.hermesHome || '').trim()
    if (patch.hermesPort !== undefined) this.settings.hermesPort = Math.max(0, Math.min(65535, Number(patch.hermesPort) || 0))
    if (patch.disabledAgents !== undefined) this.settings.disabledAgents = normalizeDisabledAgents(patch.disabledAgents)
    if (patch.gatewayUrl !== undefined && String(patch.gatewayUrl).trim()) {
      this.settings.gatewayUrl = String(patch.gatewayUrl).trim().replace(/\/+$/u, '')
    }
    this.#saveSettings()
    this.logAdapter.info('[acdRemote] 设置已保存')
    if (this.running) return this.restart()
    this.#emitSnapshot()
    return this.getStatus()
  }

  setConnectPassword(newPassword) {
    const clean = String(newPassword || '')
    if (clean.length < 6) throw new Error('连接密码长度至少 6 位')
    this.password.set(clean)
    this.logAdapter.info('[acdRemote] 已更新零知识连接密码（PBKDF2，明文不落盘）')
    this.#emitSnapshot()
    return { ok: true, hasConnectPassword: true }
  }

  clearConnectPassword() {
    this.password.set('')
    this.logAdapter.info('[acdRemote] 已清除零知识连接密码')
    this.#emitSnapshot()
    return { ok: true, hasConnectPassword: false }
  }

  async setHermesAuth({ username, password } = {}) {
    let result
    if (this.agentBridge?.setHermesBasicAuth) {
      result = this.agentBridge.setHermesBasicAuth({ username, password })
    } else {
      const targetHome = this.settings.hermesHome
        ? expandHome(this.settings.hermesHome)
        : (process.env.HERMES_HOME || join(os.homedir(), '.hermes'))
      const written = writeHermesBasicAuthConfig({ hermesHome: targetHome, username, password })
      result = { ok: true, hermesHome: targetHome, username: written.username, authConfigured: true }
    }
    this.logAdapter.info(`[acdRemote] 已更新 Hermes 账号密码认证配置（scrypt 哈希落盘，账号=${result.username}）`)
    await this.#probeAgents().catch(() => {})
    this.#emitSnapshot()
    return result
  }
}
