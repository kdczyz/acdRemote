/**
 * 自托管连接密码（零明文落盘版）。
 *
 * 目标：手机端/浏览器只凭连接密码在客户端完成 PBKDF2-SHA256 派生，再通过零知识 HMAC 证明
 * （v2 `/__dsh/bind` 或 v3 `/__dsh/v3/pair`）完成身份认证，明文密码永不上网、永不落盘。
 *
 * 存储（connect-password.json，0600）：
 *   { version: 2, kdf: "PBKDF2-SHA256", iterations: 100000, salt, verifier, updatedAt }
 *   - `salt` 为每次设置密码时生成的 16 字节 CSPRNG 随机盐；
 *   - `verifier` 为 32 字节 PBKDF2-SHA256 单向派生校验密钥（不可逆反推明文密码）；
 *   - 若检测到历史遗留的明文 `value` 字段，加载时会自动原位迁移为 v2 校验器并立即擦除明文。
 */
import { createHash, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { KEY_LEN, PASSWORD_KDF_ITERATIONS, derivePasswordKey, passwordKdfSalt } from './crypto.mjs'
import { b64u, readJson, safeEqual, sha256, unb64u, writeJsonAtomic } from './util.mjs'

const PASSWORD_FILE = 'connect-password.json'
const LEGACY_DOMAIN = 'dsh-remote.connect-password.v1'
const SALT_PREFIX_V2 = 'dsh-e2e-pw:v2:'

function legacyDigest(password) {
  return createHash('sha256').update(`${LEGACY_DOMAIN}\u0000${String(password)}`).digest('base64url')
}

function makeV2Record(password) {
  const salt = `${SALT_PREFIX_V2}${b64u(randomBytes(16))}`
  const iterations = PASSWORD_KDF_ITERATIONS
  const dk = pbkdf2Sync(Buffer.from(String(password), 'utf8'), Buffer.from(salt, 'utf8'), iterations, KEY_LEN, 'sha256')
  return {
    version: 2,
    kdf: 'PBKDF2-SHA256',
    iterations,
    salt,
    verifier: b64u(dk),
    updatedAt: new Date().toISOString(),
  }
}

export class ConnectPassword {
  constructor({ stateDir, configPassword = null, logger = null }) {
    this.stateDir = stateDir
    this.path = join(stateDir, PASSWORD_FILE)
    this.logger = logger
    this.configPassword = typeof configPassword === 'string' && configPassword ? configPassword : null
  }

  #load() {
    if (!existsSync(this.path)) return null
    const raw = readJson(this.path, null)
    if (!raw || typeof raw !== 'object') return null

    // 自动原位迁移：若磁盘仍残存历史明文 `value`，立即派生 v2 不可逆校验器并原子覆写擦除明文
    if (typeof raw.value === 'string' && raw.value.length > 0) {
      const migrated = makeV2Record(raw.value)
      try {
        writeJsonAtomic(this.path, migrated, { mode: 0o600 })
        this.logger?.info?.('connect-password.json migrated from plaintext to PBKDF2-SHA256 verifier')
      } catch (err) {
        this.logger?.warn?.('failed to persist migrated connect-password.json', { error: String(err?.message ?? err) })
      }
      return migrated
    }

    if (
      raw.version === 2
      && typeof raw.salt === 'string' && raw.salt.length > 0
      && typeof raw.verifier === 'string' && raw.verifier.length > 0
      && Number.isInteger(raw.iterations) && raw.iterations >= 10_000
    ) {
      return raw
    }

    // 兼容仅含旧 hash 且无明文的极端历史文件（仅能用于 verify，无法派生 v2 零知识密钥）
    if (typeof raw.hash === 'string' && raw.hash.length > 0) {
      return raw
    }
    return null
  }

  /**
   * 严禁从磁盘暴露明文密码：始终返回 null，杜绝任何路径拼出 `?password=` 明文链接或二次落盘。
   */
  plaintext() {
    return null
  }

  /** 返回当前密码状态指纹（不含明文），供 supervisor 检测密码变更并吊销旧会话。 */
  fingerprint() {
    if (this.configPassword) {
      return `cfg:${sha256(Buffer.from(this.configPassword, 'utf8')).toString('hex').slice(0, 24)}`
    }
    const rec = this.#load()
    if (!rec) return null
    if (typeof rec.verifier === 'string' && rec.verifier) {
      return `v2:${sha256(Buffer.from(`${rec.salt}\0${rec.verifier}`, 'utf8')).toString('hex').slice(0, 24)}`
    }
    if (typeof rec.hash === 'string' && rec.hash) {
      return `v1:${rec.hash.slice(0, 24)}`
    }
    return null
  }

  /** 返回零知识口令握手所需的 KDF 参数（`/__dsh/handshake` 下发给客户端）。 */
  kdfParams(tunnelId) {
    if (this.configPassword) {
      if (typeof tunnelId !== 'string' || tunnelId.length === 0) return null
      return {
        algo: 'PBKDF2-SHA256',
        iterations: PASSWORD_KDF_ITERATIONS,
        salt: passwordKdfSalt(tunnelId),
      }
    }
    const rec = this.#load()
    if (rec && rec.version === 2 && typeof rec.verifier === 'string' && typeof rec.salt === 'string') {
      return {
        algo: 'PBKDF2-SHA256',
        iterations: rec.iterations,
        salt: rec.salt,
      }
    }
    return null
  }

  /** 返回 32 字节零知识口令派生校验密钥（全程无需明文密码落盘）。 */
  derivedKey(tunnelId) {
    if (this.configPassword) {
      if (typeof tunnelId !== 'string' || tunnelId.length === 0) return null
      return derivePasswordKey(this.configPassword, tunnelId)
    }
    const rec = this.#load()
    if (rec && rec.version === 2 && typeof rec.verifier === 'string') {
      try {
        const buf = unb64u(rec.verifier)
        return buf.length === KEY_LEN ? buf : null
      } catch {
        return null
      }
    }
    return null
  }

  /** 是否已配置有效连接密码（支持零知识口令认证）。 */
  enabled() {
    if (this.configPassword) return true
    const rec = this.#load()
    return Boolean(rec && (typeof rec.verifier === 'string' || typeof rec.hash === 'string'))
  }

  /** 校验提交的口令（恒定时间比较；供兼容模式或单元测试使用）。 */
  verify(password) {
    if (typeof password !== 'string' || password.length === 0) return false
    if (this.configPassword) {
      return safeEqual(legacyDigest(password), legacyDigest(this.configPassword))
    }
    const rec = this.#load()
    if (!rec) return false
    if (rec.version === 2 && typeof rec.verifier === 'string' && typeof rec.salt === 'string') {
      try {
        const expected = unb64u(rec.verifier)
        const actual = pbkdf2Sync(
          Buffer.from(password, 'utf8'),
          Buffer.from(rec.salt, 'utf8'),
          rec.iterations,
          expected.length,
          'sha256',
        )
        return actual.length === expected.length && timingSafeEqual(actual, expected)
      } catch {
        return false
      }
    }
    if (typeof rec.hash === 'string' && rec.hash.length > 0) {
      return safeEqual(legacyDigest(password), rec.hash)
    }
    return false
  }

  /** 设置连接密码：仅将加盐 PBKDF2-SHA256 单向校验器写入 0600 文件，绝不落盘明文。空密码表示清除。 */
  set(password) {
    if (typeof password !== 'string' || password.trim() === '') {
      try {
        writeJsonAtomic(this.path, {}, { mode: 0o600 })
        return true
      } catch {
        return false
      }
    }
    try {
      const record = makeV2Record(password)
      writeJsonAtomic(this.path, record, { mode: 0o600 })
      return true
    } catch {
      return false
    }
  }

  describe() {
    const rec = this.configPassword ? null : this.#load()
    return {
      enabled: this.enabled(),
      source: this.configPassword ? 'config' : rec ? 'file' : null,
      format: this.configPassword ? 'memory' : (rec?.version === 2 ? 'pbkdf2-v2' : rec?.hash ? 'legacy-hash' : null),
      path: this.path,
    }
  }
}
