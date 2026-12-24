/**
 * E2EE v3 非对称设备凭证注册表（ECDSA P-256 公钥 + 一次性随机挑战签名）。
 *
 * 核心安全属性：
 *   1. 服务端（含中转服务器与本机状态文件）永远只保存设备公钥 SPKI（{credId, pubSpki, tunnelId, exp}），
 *      绝不保存私钥或任何可复用的 bearer token；即便完整拖库也无法伪造任何一次登录签名；
 *   2. 配对码一次性使用、5 分钟过期、用完即焚；
 *   3. 每次认证挑战下发 16 字节 CSPRNG 随机 nonce，2 分钟过期、单次消费即焚，且签名强绑定
 *      (nonce || tunnelId || timestamp || 临时 ECDH 公钥 || 服务端公钥)，防重放、防 MITM；
 *   4. 同时兼容浏览器 WebCrypto（IEEE P1363 64 字节签名）与 Android Keystore / OpenSSL（ASN.1 DER 签名）。
 */

import {
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto'
import { existsSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { v3AuthTranscript } from './crypto.mjs'
import { b64u, ensureDir, readJson, sha256, unb64u, writeJsonAtomic } from './util.mjs'

const CREDENTIALS_FILE = 'credentials.json'
const PAIRING_FILE = 'pairing-codes.json'
const DEFAULT_CRED_TTL_MS = 365 * 24 * 60 * 60 * 1000 // 默认 1 年，可随时单设备吊销
const DEFAULT_PAIR_TTL_MS = 5 * 60 * 1000 // 一次性配对码 5 分钟过期
const DEFAULT_CHALLENGE_TTL_MS = 2 * 60 * 1000 // 挑战 nonce 2 分钟过期
const MAX_CLOCK_SKEW_MS = 120_000 // 签名时间戳允许 ±120s 偏差
const MAX_PAIRING_CODES = 16
const MAX_CHALLENGES = 512

const nullLogger = { info() {}, warn() {}, error() {} }

function safeEqualText(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const ba = Buffer.from(a, 'utf8')
  const bb = Buffer.from(b, 'utf8')
  if (ba.length !== bb.length) return false
  return timingSafeEqual(ba, bb)
}

/** 校验并导入客户端提交的 ECDSA P-256 SPKI 公钥（base64url）。 */
export function parseEcP256Spki(pubSpkiB64) {
  if (typeof pubSpkiB64 !== 'string' || pubSpkiB64.length < 40 || pubSpkiB64.length > 512) {
    throw new Error('bad_public_key_length')
  }
  const der = unb64u(pubSpkiB64)
  if (der.length < 64 || der.length > 256) {
    throw new Error('bad_public_key_der')
  }
  const keyObj = createPublicKey({ key: der, format: 'der', type: 'spki' })
  if (keyObj.asymmetricKeyType !== 'ec') {
    throw new Error('public_key_must_be_ec')
  }
  const namedCurve = keyObj.asymmetricKeyDetails?.namedCurve
  if (namedCurve !== 'prime256v1' && namedCurve !== 'P-256') {
    throw new Error(`unsupported_curve:${String(namedCurve)}`)
  }
  const canonicalSpki = b64u(keyObj.export({ format: 'der', type: 'spki' }))
  return { keyObj, canonicalSpki }
}

/**
 * 校验 ECDSA P-256 SHA-256 签名：
 * 自动识别 WebCrypto 输出的 64 字节 IEEE P1363 原始签名，以及 Android Keystore / OpenSSL 输出的 ASN.1 DER 签名。
 */
export function verifyEcdsaP256Signature({ pubSpki, payload, signatureB64 }) {
  if (typeof signatureB64 !== 'string' || signatureB64.length < 40 || signatureB64.length > 256) {
    return false
  }
  let sigBuf
  try {
    sigBuf = unb64u(signatureB64)
  } catch {
    return false
  }
  let keyObj
  try {
    ({ keyObj } = parseEcP256Spki(pubSpki))
  } catch {
    return false
  }

  // 1) WebCrypto ECDSA P-256 固定输出 64 字节 IEEE P1363 (r || s)
  if (sigBuf.length === 64) {
    try {
      return cryptoVerify('sha256', payload, { key: keyObj, dsaEncoding: 'ieee-p1363' }, sigBuf)
    } catch {
      return false
    }
  }
  // 2) Android Keystore / OpenSSL ASN.1 DER 签名（以 0x30 SEQUENCE 开头）
  if (sigBuf.length >= 66 && sigBuf.length <= 80 && sigBuf[0] === 0x30) {
    try {
      return cryptoVerify('sha256', payload, { key: keyObj, dsaEncoding: 'der' }, sigBuf)
    } catch {
      return false
    }
  }
  return false
}

export class CredentialStore {
  constructor({
    stateDir,
    challengeTtlMs = DEFAULT_CHALLENGE_TTL_MS,
    credentialTtlMs = DEFAULT_CRED_TTL_MS,
    logger = nullLogger,
  }) {
    this.stateDir = stateDir
    this.credentialsPath = join(stateDir, CREDENTIALS_FILE)
    this.pairingPath = join(stateDir, PAIRING_FILE)
    this.challengeTtlMs = challengeTtlMs
    this.credentialTtlMs = credentialTtlMs
    this.logger = logger

    /** @type {Map<string, { credId: string, pubSpki: string, tunnelId: string, label: string, createdAt: number, lastUsedAt: number, exp: number }>} */
    this.credentials = new Map()
    /** @type {Map<string, { nonce: string, credId: string, kid: string, spk: string, tunnelId: string, expiresAt: number }>} */
    this.challenges = new Map()
    this.#lastCredMtime = 0
    this.#loadCredentials(true)
  }

  #lastCredMtime

  #loadCredentials(force = false) {
    if (!existsSync(this.credentialsPath)) {
      if (force) this.credentials.clear()
      return
    }
    try {
      const mtime = statSync(this.credentialsPath).mtimeMs
      if (!force && mtime === this.#lastCredMtime) return
      this.#lastCredMtime = mtime
      const raw = readJson(this.credentialsPath, null)
      const list = Array.isArray(raw?.credentials) ? raw.credentials : []
      const now = Date.now()
      const next = new Map()
      for (const item of list) {
        if (!item || typeof item.credId !== 'string' || typeof item.pubSpki !== 'string') continue
        if (item.exp && Number(item.exp) < now) continue
        next.set(item.credId, {
          credId: item.credId,
          pubSpki: item.pubSpki,
          tunnelId: String(item.tunnelId || ''),
          label: String(item.label || '').slice(0, 80),
          createdAt: Number(item.createdAt || now),
          lastUsedAt: Number(item.lastUsedAt || 0),
          exp: Number(item.exp || (now + this.credentialTtlMs)),
        })
      }
      this.credentials = next
    } catch {}
  }

  #saveCredentials() {
    ensureDir(this.stateDir)
    const now = Date.now()
    const list = []
    for (const rec of this.credentials.values()) {
      if (rec.exp && rec.exp < now) continue
      // 严禁落盘任何私钥或可复用秘钥，仅持久化公钥元数据
      list.push({
        credId: rec.credId,
        pubSpki: rec.pubSpki,
        tunnelId: rec.tunnelId,
        label: rec.label,
        createdAt: rec.createdAt,
        lastUsedAt: rec.lastUsedAt,
        exp: rec.exp,
      })
    }
    writeJsonAtomic(this.credentialsPath, { version: 3, updatedAt: now, credentials: list }, { mode: 0o600 })
    try { this.#lastCredMtime = statSync(this.credentialsPath).mtimeMs } catch {}
  }

  reload() {
    this.#loadCredentials(false)
  }

  // ── 一次性配对码（跨进程通过 0600 文件同步，用完即焚） ───────────────────────

  #readPairingCodes() {
    const raw = readJson(this.pairingPath, null)
    const now = Date.now()
    const list = Array.isArray(raw?.codes) ? raw.codes : []
    return list.filter((item) => item && typeof item.codeHash === 'string' && Number(item.expiresAt) > now)
  }

  #writePairingCodes(codes) {
    ensureDir(this.stateDir)
    writeJsonAtomic(this.pairingPath, { version: 1, updatedAt: Date.now(), codes }, { mode: 0o600 })
  }

  /** 生成一次性设备配对码（默认 5 分钟过期，仅落盘哈希，用完即焚）。 */
  issuePairingCode({ tunnelId = '', label = '', ttlMs = DEFAULT_PAIR_TTL_MS } = {}) {
    const now = Date.now()
    const code = b64u(randomBytes(16))
    const codeHash = sha256(Buffer.from(code, 'utf8')).toString('hex')
    const expiresAt = now + Math.max(30_000, Math.min(Number(ttlMs) || DEFAULT_PAIR_TTL_MS, 30 * 60_000))
    const active = this.#readPairingCodes()
    active.push({
      codeHash,
      tunnelId: String(tunnelId || ''),
      label: String(label || '').slice(0, 80),
      createdAt: now,
      expiresAt,
    })
    while (active.length > MAX_PAIRING_CODES) active.shift()
    this.#writePairingCodes(active)
    return { code, expiresAt, ttlSec: Math.round((expiresAt - now) / 1000) }
  }

  /** 校验并消费一次性配对码（成功即立刻焚毁，重放必失败）。 */
  consumePairingCode(inputCode, expectedTunnelId = '') {
    const clean = String(inputCode || '').trim()
    if (clean.length < 12 || clean.length > 128) return null
    const inputHash = sha256(Buffer.from(clean, 'utf8')).toString('hex')
    const active = this.#readPairingCodes()
    let matchedIndex = -1
    for (let i = 0; i < active.length; i += 1) {
      if (safeEqualText(active[i].codeHash, inputHash)) {
        matchedIndex = i
        break
      }
    }
    if (matchedIndex === -1) return null
    const matched = active[matchedIndex]
    if (matched.tunnelId && expectedTunnelId && matched.tunnelId !== expectedTunnelId) {
      return null
    }
    active.splice(matchedIndex, 1)
    this.#writePairingCodes(active)
    return matched
  }

  // ── 公钥凭证注册与吊销 ───────────────────────────────────────────────────────

  /** 注册一台新设备的 ECDSA P-256 公钥（仅存公钥，绝不存私钥）。 */
  register({ pubSpki, tunnelId, label = '', ttlMs = this.credentialTtlMs } = {}) {
    this.#loadCredentials(false)
    const { canonicalSpki } = parseEcP256Spki(pubSpki)
    if (typeof tunnelId !== 'string' || tunnelId.length === 0) {
      throw new Error('tunnel_id_required')
    }
    const now = Date.now()
    // 同一台设备重复配对（相同公钥 + 相同 tunnelId）复用 credId，避免膨胀
    for (const existing of this.credentials.values()) {
      if (existing.pubSpki === canonicalSpki && existing.tunnelId === tunnelId) {
        existing.lastUsedAt = now
        existing.exp = now + ttlMs
        if (label) existing.label = String(label).slice(0, 80)
        this.#saveCredentials()
        return { ...existing }
      }
    }
    const credId = `c_${b64u(randomBytes(12))}`
    const record = {
      credId,
      pubSpki: canonicalSpki,
      tunnelId,
      label: String(label || 'Device').slice(0, 80),
      createdAt: now,
      lastUsedAt: 0,
      exp: now + ttlMs,
    }
    this.credentials.set(credId, record)
    this.#saveCredentials()
    this.logger?.info?.('v3 credential registered', { credId, tunnelId, label: record.label })
    return { ...record }
  }

  get(credId) {
    this.#loadCredentials(false)
    const rec = this.credentials.get(String(credId || ''))
    if (!rec) return null
    if (rec.exp && rec.exp < Date.now()) {
      this.credentials.delete(rec.credId)
      this.#saveCredentials()
      return null
    }
    return rec
  }

  list() {
    this.#loadCredentials(false)
    const now = Date.now()
    const out = []
    for (const rec of this.credentials.values()) {
      if (rec.exp && rec.exp < now) continue
      out.push({
        credId: rec.credId,
        tunnelId: rec.tunnelId,
        label: rec.label,
        pubFingerprint: sha256(unb64u(rec.pubSpki)).toString('hex').slice(0, 16),
        createdAt: rec.createdAt,
        lastUsedAt: rec.lastUsedAt,
        exp: rec.exp,
      })
    }
    out.sort((a, b) => (b.lastUsedAt || b.createdAt) - (a.lastUsedAt || a.createdAt))
    return out
  }

  revoke(credId) {
    this.#loadCredentials(false)
    const existed = this.credentials.delete(String(credId || ''))
    if (existed) {
      this.#saveCredentials()
      for (const [nonce, ch] of this.challenges.entries()) {
        if (ch.credId === credId) this.challenges.delete(nonce)
      }
    }
    return existed
  }

  revokeByTunnel(tunnelId) {
    this.#loadCredentials(false)
    let count = 0
    for (const [credId, rec] of this.credentials.entries()) {
      if (rec.tunnelId === tunnelId) {
        this.credentials.delete(credId)
        count += 1
      }
    }
    if (count > 0) this.#saveCredentials()
    return count
  }

  revokeAll() {
    this.#loadCredentials(false)
    const count = this.credentials.size
    this.credentials.clear()
    this.challenges.clear()
    this.#saveCredentials()
    return count
  }

  // ── 一次性随机挑战与验签 ─────────────────────────────────────────────────────

  #pruneChallenges() {
    const now = Date.now()
    for (const [nonce, ch] of this.challenges.entries()) {
      if (ch.expiresAt <= now) this.challenges.delete(nonce)
    }
    while (this.challenges.size >= MAX_CHALLENGES) {
      const oldestKey = this.challenges.keys().next().value
      if (!oldestKey) break
      this.challenges.delete(oldestKey)
    }
  }

  /** 为已注册设备签发 16 字节随机 nonce（一次性、2 分钟过期）。 */
  issueChallenge({ credId, kid, spk, tunnelId }) {
    this.#pruneChallenges()
    const nonce = b64u(randomBytes(16))
    const expiresAt = Date.now() + this.challengeTtlMs
    const challenge = {
      nonce,
      credId,
      kid,
      spk,
      tunnelId,
      expiresAt,
    }
    this.challenges.set(nonce, challenge)
    return challenge
  }

  /** 单次消费挑战 nonce：取出即立刻删除（用完即焚，重放必拒）。 */
  consumeChallenge(nonce, credId) {
    const ch = this.challenges.get(String(nonce || ''))
    if (!ch) return null
    this.challenges.delete(ch.nonce)
    if (ch.expiresAt < Date.now()) return null
    if (ch.credId !== credId) return null
    return ch
  }

  /**
   * 校验客户端对挑战的 ECDSA P-256 签名：
   *   1) 检查时间戳窗口（±120s）；
   *   2) 检查公钥记录有效且 tunnelId 匹配；
   *   3) 验证 ECDSA-SHA256 签名（同时兼容 WebCrypto IEEE P1363 与 Android Keystore DER）。
   */
  verifyChallengeSignature({ credId, nonce, tunnelId, ts, cpk, spk, sig }) {
    const tsNum = Number(ts)
    if (!Number.isFinite(tsNum) || Math.abs(Date.now() - tsNum) > MAX_CLOCK_SKEW_MS) {
      return { ok: false, error: 'timestamp_out_of_window' }
    }
    const rec = this.get(credId)
    if (!rec) {
      return { ok: false, error: 'credential_not_found' }
    }
    if (rec.tunnelId !== tunnelId) {
      return { ok: false, error: 'tunnel_mismatch' }
    }
    const payload = v3AuthTranscript({ nonce, tunnelId, ts: tsNum, cpk, spk })
    const valid = verifyEcdsaP256Signature({
      pubSpki: rec.pubSpki,
      payload,
      signatureB64: sig,
    })
    if (!valid) {
      return { ok: false, error: 'bad_signature' }
    }
    rec.lastUsedAt = Date.now()
    this.#saveCredentials()
    return { ok: true, credential: rec }
  }
}
