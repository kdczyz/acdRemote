/**
 * 设备静态身份公钥本地 Pinning 与撤销墓碑存储（Fail Closed）。
 *
 * - 首次通过账号 membership 校验后固定远端 deviceId/hostId 的 fingerprint 与 spk；
 * - 已知设备若 fingerprint 或 spk 突然变化，拒绝连接（PEER_IDENTITY_MISMATCH），防止服务端被攻破后静默换钥；
 * - 已撤销设备写入永久墓碑（revoked: true），同 deviceId 不能再用原公钥或新公钥静默重新绑定（DEVICE_REVOKED）。
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { timingSafeEqual } from 'node:crypto'
import { dirname } from 'node:path'

function safeEqual(a, b) {
  const ab = Buffer.from(String(a || ''), 'utf8')
  const bb = Buffer.from(String(b || ''), 'utf8')
  if (ab.length !== bb.length) return false
  return timingSafeEqual(ab, bb)
}

export class IdentityPinStore {
  constructor(filePath = null) {
    this.filePath = filePath
    this.entries = new Map()
    this.#load()
  }

  #load() {
    if (!this.filePath || !existsSync(this.filePath)) return
    try {
      const parsed = JSON.parse(readFileSync(this.filePath, 'utf8'))
      const map = parsed?.pins && typeof parsed.pins === 'object' ? parsed.pins : {}
      for (const [id, rec] of Object.entries(map)) {
        if (rec && typeof rec === 'object') {
          this.entries.set(String(id), { ...rec })
        }
      }
    } catch {
      this.entries.clear()
    }
  }

  #save() {
    if (!this.filePath) return
    const dir = dirname(this.filePath)
    mkdirSync(dir, { recursive: true })
    const tmp = `${this.filePath}.tmp-${process.pid}-${Date.now()}`
    const payload = JSON.stringify({
      version: 1,
      updatedAt: new Date().toISOString(),
      pins: Object.fromEntries(this.entries.entries()),
    }, null, 2)
    writeFileSync(tmp, payload, { mode: 0o600 })
    renameSync(tmp, this.filePath)
    try { chmodSync(this.filePath, 0o600) } catch {}
  }

  get(deviceId) {
    const key = String(deviceId || '').trim().toLowerCase()
    return key ? (this.entries.get(key) || null) : null
  }

  /**
   * 校验或首次固定远端设备身份。
   * 返回 { ok: true, firstUse, pinned } 或 { ok: false, code, reason }。
   */
  verifyOrPin(deviceId, { fingerprint = '', spk = '', kid = '', role = 'host' } = {}) {
    const key = String(deviceId || '').trim().toLowerCase()
    const fp = String(fingerprint || '').trim().toLowerCase()
    const pub = String(spk || '').trim()
    if (!key) return { ok: false, code: 'INVALID_DEVICE_ID', reason: '设备标识为空' }
    if (!fp && !pub) return { ok: false, code: 'MISSING_IDENTITY_KEY', reason: '缺少远端身份公钥或指纹' }

    const existing = this.entries.get(key)
    if (existing?.revoked) {
      return { ok: false, code: 'DEVICE_REVOKED', reason: `设备 ${key} 已被撤销（墓碑记录）` }
    }
    if (!existing) {
      const record = {
        deviceId: key,
        role,
        fingerprint: fp,
        spk: pub,
        kid: String(kid || ''),
        pinnedAt: new Date().toISOString(),
        revoked: false,
      }
      this.entries.set(key, record)
      this.#save()
      return { ok: true, firstUse: true, pinned: record }
    }

    if (existing.fingerprint && fp && !safeEqual(existing.fingerprint, fp)) {
      return {
        ok: false,
        code: 'PEER_IDENTITY_MISMATCH',
        reason: `设备 ${key} 指纹突变（本地固定 ${existing.fingerprint.slice(0, 12)}… ≠ 远端 ${fp.slice(0, 12)}…）`,
        expected: existing.fingerprint,
        actual: fp,
      }
    }
    if (existing.spk && pub && !safeEqual(existing.spk, pub)) {
      return {
        ok: false,
        code: 'PEER_IDENTITY_MISMATCH',
        reason: `设备 ${key} 公钥突变（拒绝静默替换身份）`,
      }
    }
    let updated = false
    if (!existing.fingerprint && fp) {
      existing.fingerprint = fp
      updated = true
    }
    if (!existing.spk && pub) {
      existing.spk = pub
      updated = true
    }
    if (kid && existing.kid !== String(kid)) {
      existing.kid = String(kid)
      updated = true
    }
    if (updated) this.#save()
    return { ok: true, firstUse: false, pinned: existing }
  }

  /** 将设备标记为永久撤销墓碑（不可被后续 verifyOrPin 覆盖）。 */
  revoke(deviceId, reason = 'manual') {
    const key = String(deviceId || '').trim().toLowerCase()
    if (!key) return null
    const existing = this.entries.get(key) || { deviceId: key, fingerprint: '', spk: '', kid: '' }
    const record = {
      ...existing,
      revoked: true,
      revokedAt: new Date().toISOString(),
      revokeReason: String(reason || 'manual'),
    }
    this.entries.set(key, record)
    this.#save()
    return record
  }

  list() {
    return [...this.entries.values()]
  }
}
