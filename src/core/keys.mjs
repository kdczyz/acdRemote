/**
 * 密钥环：relay 长期身份（ECDH P-256）+ 对外访问密钥（PSK）+ 兼容用明文 token。
 *
 * 轮换语义：
 *   - active PSK 到期前 rotate() 生成新 active；旧 PSK 进入 grace 窗口继续可验证；
 *   - grace 结束后旧 PSK 失效，已建立会话不受影响（会话密钥独立于 PSK）；
 *   - 新 PSK 通过已加密的会话回传（会话内 renew 帧 + 响应元数据），浏览器自动续期。
 */
import { dirname, join } from 'node:path'
import { existsSync, statSync } from 'node:fs'
import { b64u, randomBytes, randomToken, readJson, safeEqual, sha256, writeJsonAtomic } from './util.mjs'
import { generateRelayIdentity, normalizePsk } from './crypto.mjs'

const ROTATE_HOURS = 12
const GRACE_MINUTES = 60

export class KeyRing {
  constructor({ statePath, logger, rotateHours = ROTATE_HOURS, graceMinutes = GRACE_MINUTES, relayRotateHours = 0, tunnelId = null, readLegacyIdentity = true }) {
    this.statePath = statePath
    this.logger = logger
    this.rotateHours = rotateHours
    this.graceMinutes = graceMinutes
    this.relayRotateHours = relayRotateHours
    this.readLegacyIdentity = Boolean(readLegacyIdentity)
    this.pinnedTunnelId = (typeof tunnelId === 'string' && tunnelId.trim().length >= 2) ? tunnelId.trim() : null
    this.state = this.#load()
    if (this.pinnedTunnelId && this.state.tunnelId !== this.pinnedTunnelId) {
      this.state.tunnelId = this.pinnedTunnelId
      this.save()
    }
    this.stateMtimeMs = this.#stateMtime()
  }

  #stateMtime() {
    try {
      return statSync(this.statePath).mtimeMs
    } catch {
      return 0
    }
  }

  /** 外部（CLI rotate）改动后重新装载，避免长驻进程覆盖。 */
  reload() {
    const mtime = this.#stateMtime()
    if (mtime === this.stateMtimeMs) return false
    this.state = this.#load()
    this.stateMtimeMs = mtime
    return true
  }

  #load() {
    const raw = readJson(this.statePath, null)
    if (raw && Array.isArray(raw.psks) && Array.isArray(raw.identities) && raw.identities.length > 0) {
      if (typeof raw.tunnelId !== 'string' || raw.tunnelId.length < 8) {
        raw.tunnelId = this.#initialTunnelId()
        writeJsonAtomic(this.statePath, raw)
      }
      return raw
    }
    const identity = generateRelayIdentity()
    const state = {
      version: 1,
      tunnelId: this.#initialTunnelId(),
      identities: [identity],
      psks: [],
      legacy: [],
      createdAt: Date.now(),
    }
    const psk = this.#mintPsk(Date.now())
    state.psks.push(psk)
    writeJsonAtomic(this.statePath, state)
    return state
  }

  #initialTunnelId() {
    if (this.pinnedTunnelId) return this.pinnedTunnelId
    const gwId = this.#readGatewayHostId()
    if (gwId) return gwId
    return `t${randomBytes(8).toString('hex')}`
  }

  #readGatewayHostId() {
    if (!this.readLegacyIdentity) return null
    try {
      const gwPath = join(dirname(this.statePath), 'gateway-identity.json')
      if (!existsSync(gwPath)) return null
      const gw = readJson(gwPath, null)
      if (gw && typeof gw.hostId === 'string' && /^[a-zA-Z0-9_-]{2,64}(?:\/[a-zA-Z0-9_-]{1,32})?$/.test(gw.hostId)) {
        return gw.hostId
      }
    } catch {}
    return null
  }

  /**
   * 当前网关的唯一隧道隔离 ID：
   * - 多 Agent 模式下严格锚定到显式传入的 pinnedTunnelId（每个 Agent 各自 1:1 绑定）；
   * - Worker 固定中转模式下自动锚定到 gateway-identity.json 的 hostId（与 Cloudflare DO 1:1 绑定）；
   * - 临时隧道模式下使用本机 keyring.json 持久化的独立 tunnelId。
   */
  get tunnelId() {
    if (this.pinnedTunnelId) return this.pinnedTunnelId
    const gwId = this.#readGatewayHostId()
    if (gwId) return gwId
    if (typeof this.state.tunnelId === 'string' && this.state.tunnelId.length >= 2) {
      return this.state.tunnelId
    }
    return this.identity.kid
  }

  /** 隧道加密指纹（用于 UI 展示与端到端人工核验）。 */
  fingerprint() {
    return sha256(Buffer.from(`${this.tunnelId}:${this.identity.spki}`, 'utf8')).toString('hex').slice(0, 12)
  }

  /** 重置隧道身份时强制轮换长期 ECDH 密钥对并更新 tunnelId，确保旧隧道彻底作废。 */
  /**
   * 账号设备（hostId 形如 <slug>/remoteN）的 tunnelId 必须等于 hostId。
   *
   * 网关签发的账号票据把 hostId 写进 payload，宿主机用 tunnelId 校验票据归属；
   * 从旧版升级上来的 keyring 往往还留着 legacy tunnelId（h...），此时 App 绑定
   * 必然 account_ticket_host_mismatch——表现成「账号已登录却永远连不上」。
   * 只改 tunnelId、保留长期身份与 PSK；旧 E2EE 会话因此失效，客户端会重新握手。
   */
  adoptTunnelId(nextTunnelId = null) {
    const next = String(nextTunnelId ?? '').trim()
    if (!next || next.length < 2) return false
    if (this.state.tunnelId === next && (!this.pinnedTunnelId || this.pinnedTunnelId === next)) return false
    const previous = this.state.tunnelId
    this.state.tunnelId = next
    if (this.pinnedTunnelId !== null || !this.readLegacyIdentity) {
      this.pinnedTunnelId = next
    }
    this.save()
    this.logger?.info?.('tunnel id migrated to account host id', { previous, next })
    return true
  }

  rotateIdentityAndTunnel(nextTunnelId = null) {
    const next = generateRelayIdentity()
    this.state.identities = [next]
    this.state.tunnelId = (typeof nextTunnelId === 'string' && nextTunnelId.length >= 8)
      ? nextTunnelId
      : `t${randomBytes(8).toString('hex')}`
    this.save()
    this.logger?.info?.('relay identity & tunnel rotated', { kid: next.kid, tunnelId: this.state.tunnelId })
    return { kid: next.kid, tunnelId: this.tunnelId }
  }

  #mintPsk(now) {
    return {
      kid: randomBytes(6).toString('hex'),
      psk: randomToken(32),
      createdAt: now,
      expiresAt: now + this.rotateHours * 3_600_000,
      graceUntil: null,
      retiredAt: null,
    }
  }

  save() {
    writeJsonAtomic(this.statePath, this.state)
    this.stateMtimeMs = this.#stateMtime()
  }

  get identity() {
    return this.state.identities[this.state.identities.length - 1]
  }

  identityById(kid) {
    return this.state.identities.find((item) => item.kid === kid) ?? null
  }

  /** 已停用但仍可用于握手（旧会话续期）的身份，保留一份。 */
  identitiesForHandshake() {
    return this.state.identities.slice(-2)
  }

  rotateRelayIdentityIfDue(now = Date.now()) {
    const hours = Number(this.relayRotateHours)
    // 默认 0 表示长期静态身份密钥不自动轮换，避免破坏客户端指纹固定（TOFU Pinning）；
    // 仅显式配置正数或调用 rotateIdentityAndTunnel() 重置身份时才轮换。
    if (!Number.isFinite(hours) || hours <= 0) return false
    const current = this.identity
    if (now - current.createdAt < hours * 3_600_000) return false
    const next = generateRelayIdentity()
    this.state.identities = [...this.state.identities.slice(-1), next]
    this.save()
    this.logger?.info?.('relay identity rotated', { kid: next.kid })
    return true
  }

  activePsk() {
    const now = Date.now()
    return this.state.psks.find((item) => !item.retiredAt && item.expiresAt > now) ?? null
  }

  /** 需要主动续期（剩余寿命不足 1/4）时返回 true。 */
  rotationDue(now = Date.now()) {
    const active = this.activePsk()
    if (!active) return true
    const lifetime = active.expiresAt - active.createdAt
    return now > active.expiresAt - lifetime / 4
  }

  rotatePsk(now = Date.now(), { force = false } = {}) {
    const active = this.activePsk()
    if (active && !force && !this.rotationDue(now)) return active
    if (active) {
      active.retiredAt = now
      active.graceUntil = now + this.graceMinutes * 60_000
    }
    const next = this.#mintPsk(now)
    this.state.psks.push(next)
    // 只保留 active + grace 内的条目
    this.state.psks = this.state.psks.filter((item) => !item.graceUntil || item.graceUntil > now)
    this.save()
    this.logger?.info?.('psk rotated', {
      kid: next.kid,
      retired: active?.kid ?? null,
      graceUntil: active?.graceUntil ? new Date(active.graceUntil).toISOString() : null,
    })
    return next
  }

  /** 供绑定校验：active + grace 内的所有 PSK。 */
  candidates(now = Date.now()) {
    return this.state.psks.filter((item) => !item.retiredAt || (item.graceUntil ?? 0) > now)
  }

  findPskByValue(value) {
    const normalized = normalizePsk(value)
    for (const item of this.state.psks) {
      if (safeEqual(normalized, normalizePsk(item.psk))) return item
    }
    return null
  }

  /** App 直连令牌：长期复用，避免每次打开弹窗都轮换导致已连接设备失效。 */
  appToken(now = Date.now(), ttlDays = 30) {
    const existing = this.state.legacy.find((item) => item.kind === 'app' && item.expiresAt > now)
    if (existing) return existing.token
    const token = randomToken(32)
    this.state.legacy = this.state.legacy.filter((item) => item.expiresAt > now)
    this.state.legacy.push({ kind: 'app', token, createdAt: now, expiresAt: now + ttlDays * 86_400_000 })
    this.save()
    return token
  }

  /** 轮换 App 直连令牌（旧令牌立即失效，已连接客户端需要重新扫码）。 */
  rotateAppToken(now = Date.now(), ttlDays = 30) {
    this.state.legacy = this.state.legacy.filter((item) => item.kind !== 'app')
    const token = randomToken(32)
    this.state.legacy.push({ kind: 'app', token, createdAt: now, expiresAt: now + ttlDays * 86_400_000 })
    this.save()
    return token
  }

  verifyAppToken(token, now = Date.now()) {
    if (typeof token !== 'string' || token.length === 0) return false
    return this.state.legacy.some(
      (item) => item.kind === 'app' && item.expiresAt > now && safeEqual(Buffer.from(item.token), Buffer.from(token)),
    )
  }

  issueLegacyToken(now = Date.now(), ttlHours = 24) {
    const token = randomToken(32)
    this.state.legacy.push({ token, createdAt: now, expiresAt: now + ttlHours * 3_600_000 })
    this.state.legacy = this.state.legacy.filter((item) => item.expiresAt > now)
    this.save()
    return token
  }

  verifyLegacyToken(token, now = Date.now()) {
    if (typeof token !== 'string' || token.length === 0) return false
    return this.state.legacy.some((item) => item.expiresAt > now && safeEqual(Buffer.from(item.token), Buffer.from(token)))
  }

  /** 对外链接：密钥放在 fragment，浏览器不会把它发给 Cloudflare。 */
  link(publicUrl) {
    const base = String(publicUrl ?? '').replace(/\/+$/, '')
    const active = this.activePsk()
    return active ? `${base}/#k=${active.psk}` : `${base}/`
  }

  legacyLink(publicUrl) {
    const base = String(publicUrl ?? '').replace(/\/+$/, '')
    const token = this.issueLegacyToken()
    return `${base}/?token=${token}`
  }

  /** 给 Android 客户端扫码用的明文握手链接（`?token=`）。 */
  appLink(publicUrl) {
    const base = String(publicUrl ?? '').replace(/\/+$/, '')
    return `${base}/?token=${this.appToken()}`
  }

  describe() {
    const active = this.activePsk()
    return {
      path: this.statePath,
      tunnelId: this.tunnelId,
      fingerprint: this.fingerprint(),
      relayKid: this.identity.kid,
      pskKid: active?.kid ?? null,
      pskExpiresAt: active ? new Date(active.expiresAt).toISOString() : null,
      psks: this.state.psks.map((item) => ({
        kid: item.kid,
        createdAt: new Date(item.createdAt).toISOString(),
        expiresAt: new Date(item.expiresAt).toISOString(),
        graceUntil: item.graceUntil ? new Date(item.graceUntil).toISOString() : null,
      })),
      legacyTokens: this.state.legacy.length,
    }
  }
}

export function keyRingPath(stateDir) {
  return join(stateDir, 'keyring.json')
}

export function pskFingerprint(psk) {
  return b64u(Buffer.from(psk)).slice(0, 8)
}