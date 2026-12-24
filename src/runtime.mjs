/**
 * acdRemote 统一宿主机运行时。
 *
 * 将以下三端聚合到同一条零知识 E2EE 通道（同 hostId、同局域网直连、同 9 域名容灾）：
 *   1. DSH Web 上游（自动探测本机运行中的 dsh web，不强杀不重启）
 *   2. Antigravity Desktop / language_server（ConnectRPC + WS 实时流，CSRF 仅本机注入）
 *   3. Codex Desktop / app-server（复用运行中共享 unix:// / proxy 守护进程）
 *   + 跨平台任意可读目录文件系统（Linux/macOS/Windows 盘符）+ 交互式 PTY 终端
 */
import os from 'node:os'
import { EventEmitter } from 'node:events'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DEFAULTS, expandHome } from './core/config.mjs'
import { KeyRing, keyRingPath } from './core/keys.mjs'
import { SessionStore } from './core/sessions.mjs'
import { Upstream } from './core/upstream.mjs'
import { ConnectPassword } from './core/password.mjs'
import { CredentialStore } from './core/credentials.mjs'
import { createEdge } from './core/proxy.mjs'
import { createAgentBridge } from './core/agent-bridge.mjs'
import { createGatewayAgent } from './core/gateway-agent.mjs'
import { collectLanEndpoints } from './core/lan-direct.mjs'
import { writeJsonAtomic } from './core/util.mjs'
import {
  DEFAULT_GATEWAY_URL,
  clearIdentity,
  configureManualRelay,
  ensureHomeDirs,
  importSessionCookie,
  loadIdentity,
  loginWithPassword,
  publicIdentityView,
  registerAccount,
  sendEmailCode,
} from './auth.mjs'

const MAX_LOG_ENTRIES = 250
const DEFAULT_LOCAL_PORT = 44698

function readSettingsFile(homeDir) {
  const file = join(homeDir, 'config.json')
  try {
    if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
  } catch {}
  return {}
}

function buildEffectiveConfig(homeDir, identity, rawSettings = {}) {
  const cfg = structuredClone(DEFAULTS)
  cfg.home = homeDir
  cfg.stateDir = join(homeDir, 'state')
  cfg.logs = { ...cfg.logs, dir: join(homeDir, 'logs') }
  cfg.listen = {
    host: '127.0.0.1',
    port: Number(rawSettings.localPort) || DEFAULT_LOCAL_PORT,
  }
  cfg.public = { ...cfg.public, mode: 'none' }
  cfg.e2e = {
    ...cfg.e2e,
    enabled: true,
    strict: rawSettings.e2eStrict !== false,
    accountTicketSecret: String(identity?.accountTicketSecret || rawSettings.accountTicketSecret || '').trim(),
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

export class AcdRemoteRuntime extends EventEmitter {
  constructor({ homeDir = join(os.homedir(), '.acd-remote'), localPort = null, lanPort = null, logger = null } = {}) {
    super()
    this.homeDir = expandHome(homeDir)
    ensureHomeDirs(this.homeDir)
    this.externalLogger = logger
    this.logs = []
    this.settings = this.#loadSettings({ localPort, lanPort })
    this.identity = loadIdentity(this.homeDir)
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
      gatewayUrl: acd.gatewayUrl || DEFAULT_GATEWAY_URL,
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
        gatewayUrl: this.settings.gatewayUrl,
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

  async #probeAgents() {
    const bridge = this.agentBridge || createAgentBridge({ dshAvailable: () => Boolean(this.upstream?.ready), logger: this.logAdapter })
    const ownBridge = !this.agentBridge
    try {
      const [agy, codex] = await Promise.all([
        bridge.discoverAntigravity('antigravity', { allowLaunch: false }).catch(() => null),
        bridge.probeCodexStatus().catch(() => ({ available: false, transportMode: 'UNAVAILABLE', daemonReused: false })),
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
          transportMode: codex?.transportMode || 'UNAVAILABLE',
          daemonReused: Boolean(codex?.daemonReused),
        },
      }
      return this.lastCapabilities
    } finally {
      if (ownBridge) bridge.close()
    }
  }

  #readAgentStatusFile() {
    const file = join(this.homeDir, 'state', 'gateway-agent-status.json')
    try {
      if (existsSync(file)) return JSON.parse(readFileSync(file, 'utf8'))
    } catch {}
    return null
  }

  getStatus() {
    const id = this.identity
    const agentStatus = this.#readAgentStatusFile()
    const lanPort = Number(agentStatus?.lanPort || this.settings.lanPort || 0)
    const lanEndpoints = lanPort > 0 ? collectLanEndpoints(lanPort) : []
    const fingerprint = this.keys ? this.keys.fingerprint() : ''
    const activePsk = this.keys?.activePsk?.() || null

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
      settings: { ...this.settings },
      account: publicIdentityView(id),
      security: {
        e2eStrict: this.settings.e2eStrict,
        fingerprint,
        pskKid: activePsk?.kid || '',
        hasConnectPassword: Boolean(this.password?.enabled?.()),
      },
      relay: {
        state: this.running ? (agentStatus?.state || 'connecting') : 'stopped',
        activeGatewayUrl: agentStatus?.activeGatewayUrl || id?.gatewayUrl || this.settings.gatewayUrl,
        lanes: agentStatus?.lanes || { rt: 'stopped', media: 'stopped', bulk: 'stopped' },
        failoverCount: Number(agentStatus?.failoverCount || 0),
        reconnects: Number(agentStatus?.reconnects || 0),
        authError: agentStatus?.authError || '',
        lastError: agentStatus?.lastError || '',
        lanPort,
        lanEndpoints,
        publicEntryUrl: id?.gatewayUrl && id?.hostId ? `${id.gatewayUrl.replace(/\/+$/u, '')}/${id.hostId}` : '',
        manualLanUrl: lanEndpoints.length > 0 ? lanEndpoints[0].baseUrl() : `http://127.0.0.1:${this.boundLocalPort}`,
      },
      agents: this.lastCapabilities || {
        checkedAt: 0,
        platform: process.platform,
        home: os.homedir(),
        ptyMode: process.platform === 'win32' ? 'pipe' : 'pty',
        dsh: { available: false, port: null, host: '127.0.0.1', lastError: '' },
        antigravity: { available: false, running: false, transportMode: 'UNAVAILABLE', lsVersion: '', httpPort: 0 },
        codex: { available: false, transportMode: 'UNAVAILABLE', daemonReused: false },
      },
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

      this.identity = loadIdentity(this.homeDir)
      const config = buildEffectiveConfig(this.homeDir, this.identity, this.settings)
      const stateDir = config.stateDir
      this.keys = new KeyRing({
        statePath: keyRingPath(stateDir),
        logger: this.logAdapter,
        relayRotateHours: config.e2e.relayKeyRotateHours,
      })
      if (this.identity?.hostId) {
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
      this.agentBridge = createAgentBridge({
        dshAvailable: () => Boolean(this.upstream?.ready),
        logger: this.logAdapter,
      })
      this.edge = createEdge({
        config,
        keys: this.keys,
        sessions: this.sessions,
        upstream: this.upstream,
        logger: this.logAdapter,
        connectPassword: this.password,
        credentials: this.credentials,
        agentBridge: this.agentBridge,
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
      this.logAdapter.info(`[acdRemote] 统一 E2EE 代理已启动 127.0.0.1:${this.boundLocalPort} (DSH + Antigravity + Codex)`)

      if (this.identity?.gatewayUrl && this.identity?.hostId && this.identity?.secret) {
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
        this.logAdapter.info(`[acdRemote] 中继通道已启动 hostId=${this.identity.hostId} -> ${this.identity.gatewayUrl}`)
      } else {
        this.logAdapter.warn('[acdRemote] 尚未登录 QuayRemote 账号，当前仅开启本地回环代理')
      }

      this.running = true
      this.startedAt = Date.now()
      await this.#probeAgents()

      this.probeTimer = setInterval(() => {
        void this.#probeAgents().then(() => this.#emitSnapshot())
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
    this.running = false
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
    await this.#probeAgents()
    const status = this.getStatus()
    this.#emitSnapshot()
    return status
  }

  async runDiagnostics() {
    const caps = await this.#probeAgents()
    const agentStatus = this.#readAgentStatusFile()
    const checks = [
      {
        id: 'dsh',
        name: 'DSH Web 上游',
        ok: Boolean(caps.dsh.available),
        detail: caps.dsh.available
          ? `已自动挂载 ${caps.dsh.host}:${caps.dsh.port}`
          : (caps.dsh.lastError || '未检测到运行中的 dsh web（不影响 Antigravity 与 Codex 独立使用）'),
      },
      {
        id: 'antigravity',
        name: 'Antigravity Desktop Hub',
        ok: Boolean(caps.antigravity.available),
        detail: caps.antigravity.available
          ? `在线 · ${caps.antigravity.transportMode} (v${caps.antigravity.lsVersion || 'unknown'})`
          : '未检测到运行中的 language_server（打开 Antigravity 桌面版后自动挂载）',
      },
      {
        id: 'codex',
        name: 'Codex 共享守护进程',
        ok: Boolean(caps.codex.available),
        detail: caps.codex.available
          ? `可用 · ${caps.codex.transportMode}${caps.codex.daemonReused ? '（复用运行中守护进程）' : ''}`
          : '未检测到 codex CLI 或桌面应用',
      },
      {
        id: 'relay',
        name: 'QuayRemote 三泳道中继',
        ok: Boolean(this.running && agentStatus?.lanes?.rt === 'connected'),
        detail: this.identity?.hostId
          ? `rt=${agentStatus?.lanes?.rt || 'stopped'} · bulk=${agentStatus?.lanes?.bulk || 'stopped'} · media=${agentStatus?.lanes?.media || 'stopped'}`
          : '尚未登录 QuayRemote 账号',
      },
    ]
    return { checkedAt: Date.now(), checks, allOk: checks.every((c) => c.ok) }
  }

  async login(params) {
    this.identity = await loginWithPassword({ homeDir: this.homeDir, ...params })
    this.settings.gatewayUrl = this.identity.gatewayUrl
    this.#saveSettings()
    this.logAdapter.info(`[acdRemote] 账号登录成功 hostId=${this.identity.hostId}`)
    if (this.running) return this.restart()
    return this.start()
  }

  async sendCode(params) {
    return sendEmailCode(params)
  }

  async register(params) {
    this.identity = await registerAccount({ homeDir: this.homeDir, ...params })
    this.settings.gatewayUrl = this.identity.gatewayUrl
    this.#saveSettings()
    this.logAdapter.info(`[acdRemote] 注册并登记设备成功 hostId=${this.identity.hostId}`)
    if (this.running) return this.restart()
    return this.start()
  }

  async importCookie(params) {
    this.identity = await importSessionCookie({ homeDir: this.homeDir, ...params })
    this.settings.gatewayUrl = this.identity.gatewayUrl
    this.#saveSettings()
    this.logAdapter.info(`[acdRemote] 通过 Cookie 登记设备成功 hostId=${this.identity.hostId}`)
    if (this.running) return this.restart()
    return this.start()
  }

  async configureManual(params) {
    this.identity = configureManualRelay({ homeDir: this.homeDir, ...params })
    this.settings.gatewayUrl = this.identity.gatewayUrl
    this.#saveSettings()
    this.logAdapter.info(`[acdRemote] 已保存自建中转配置 hostId=${this.identity.hostId}`)
    if (this.running) return this.restart()
    return this.start()
  }

  async logout() {
    await this.stop()
    clearIdentity(this.homeDir)
    this.identity = null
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
}
