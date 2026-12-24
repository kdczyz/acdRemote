/*
 * dsh-remote 浏览器端 shim（classic script，必须先于应用模块执行）。
 *
 * 职责：
 *   1) 从 URL fragment（#k=…，不会发送给 Cloudflare）读取 PSK；
 *   2) ECDH P-256 握手 + HMAC 证明 → 建立 relay 会话；
 *   3) 劫持同源 fetch / WebSocket / EventSource，把业务数据封装为 AES-256-GCM 密文帧；
 *   4) 处理密钥轮换（响应元数据或 WS 控制帧回传新 PSK）。
 *
 * 不拦截：静态资源（由 SPA 自行按普通方式加载）与 /__dsh/* 自身的控制面请求。
 */
(() => {
  'use strict'
  if (window.__DSH_REMOTE_SHIM__) return
  window.__DSH_REMOTE_SHIM__ = { version: 1 }

  const E2E_PREFIX = '/__dsh'
  const E2E_ENDPOINT = `${E2E_PREFIX}/e2e`
  const WS_ENDPOINT = `${E2E_PREFIX}/ws`
  const HANDSHAKE_ENDPOINT = `${E2E_PREFIX}/handshake`
  const BIND_ENDPOINT = `${E2E_PREFIX}/bind`
  const V3_PAIR_ENDPOINT = `${E2E_PREFIX}/v3/pair`
  const V3_CHALLENGE_ENDPOINT = `${E2E_PREFIX}/v3/challenge`
  const V3_BIND_ENDPOINT = `${E2E_PREFIX}/v3/bind`
  const V3_IDB_NAME = 'dsh-remote-e2e-v3'
  const V3_IDB_STORE = 'credentials'
  const PSK_STORAGE = 'dshr.psk'
  const PWKEY_STORAGE = 'dshr.pwk'
  const PW_TUNNEL_STORAGE = 'dshr.pwt'
  const SID_STORAGE = 'dshr.sid'
  const FRAME_DATA = 1
  const FRAME_CONTROL = 2
  const FRAME_CLOSE = 3
  const WS_GZIP_FLAG = 0x10
  const SUPPORTS_GZIP = typeof DecompressionStream === 'function'
  const encoder = new TextEncoder()
  const decoder = new TextDecoder()

  try {
    if (new URLSearchParams(location.search).has('dsh_debug')) sessionStorage.setItem('dshr.debug', '1')
    window.__DSH_REMOTE_DEBUG__ = sessionStorage.getItem('dshr.debug') === '1'
  } catch {}

  const state = {
    psk: null,
    pwKeyB64: null,
    pwTunnelId: null,
    pskKid: null,
    credId: null,
    sid: null,
    tunnelId: null,
    protoVersion: 1,
    authMode: 'psk',
    keys: null,
    bindReady: null,
    seq: 0,
    handshakes: 0,
  }

  // ───────────────────────── base64url ─────────────────────────

  function b64u(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
    let binary = ''
    const chunk = 0x8000
    for (let i = 0; i < view.length; i += chunk) {
      binary += String.fromCharCode.apply(null, view.subarray(i, i + chunk))
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/u, '')
  }

  function unb64u(text) {
    const normalized = String(text).replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '==='.slice((normalized.length + 3) % 4)
    const binary = atob(padded)
    const out = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i)
    return out
  }

  function concatBytes(...parts) {
    const total = parts.reduce((sum, part) => sum + part.length, 0)
    const out = new Uint8Array(total)
    let offset = 0
    for (const part of parts) {
      out.set(part, offset)
      offset += part.length
    }
    return out
  }

  function textBytes(text) {
    return encoder.encode(String(text))
  }

  function readHashPsk() {
    const hash = String(location.hash || '').replace(/^#/u, '')
    if (!hash) return null
    for (const part of hash.split('&')) {
      const at = part.indexOf('=')
      if (at === -1) continue
      const name = part.slice(0, at)
      if (name !== 'k' && name !== 'key' && name !== 'psk') continue
      const value = decodeURIComponent(part.slice(at + 1))
      if (/^[A-Za-z0-9_-]{20,}$/u.test(value)) return value
    }
    return null
  }

  function currentPsk() {
    if (state.psk) return state.psk
    const fromHash = readHashPsk()
    if (fromHash) {
      state.psk = fromHash
      try { sessionStorage.setItem(PSK_STORAGE, fromHash) } catch {}
      try { localStorage.setItem(PSK_STORAGE, fromHash) } catch {}
      return fromHash
    }
    try {
      const stored = sessionStorage.getItem(PSK_STORAGE) || localStorage.getItem(PSK_STORAGE)
      if (stored) {
        state.psk = stored
        try { sessionStorage.setItem(PSK_STORAGE, stored) } catch {}
        return stored
      }
    } catch {}
    return null
  }

  function storePsk(psk, kid) {
    state.psk = psk
    if (kid) state.pskKid = kid
    try { sessionStorage.setItem(PSK_STORAGE, psk) } catch {}
    try { localStorage.setItem(PSK_STORAGE, psk) } catch {}
  }

  function currentPwKey(tunnelId) {
    if (state.pwKeyB64 && (!tunnelId || state.pwTunnelId === tunnelId)) return state.pwKeyB64
    try {
      const k = sessionStorage.getItem(PWKEY_STORAGE)
      const tid = sessionStorage.getItem(PW_TUNNEL_STORAGE)
      if (k && (!tunnelId || tid === tunnelId)) {
        state.pwKeyB64 = k
        state.pwTunnelId = tid
        return k
      }
    } catch {}
    return null
  }

  function storePwKey(keyB64, tunnelId) {
    state.pwKeyB64 = keyB64
    state.pwTunnelId = tunnelId
    try {
      sessionStorage.setItem(PWKEY_STORAGE, keyB64)
      sessionStorage.setItem(PW_TUNNEL_STORAGE, tunnelId)
    } catch {}
  }

  function clearPwKey() {
    state.pwKeyB64 = null
    state.pwTunnelId = null
    try {
      sessionStorage.removeItem(PWKEY_STORAGE)
      sessionStorage.removeItem(PW_TUNNEL_STORAGE)
    } catch {}
  }

  async function derivePasswordKeyBytes(password, saltText, iterations = 100000) {
    const baseKey = await crypto.subtle.importKey('raw', textBytes(password), 'PBKDF2', false, ['deriveBits'])
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: textBytes(saltText), iterations },
      baseKey,
      256,
    )
    return new Uint8Array(bits)
  }

  function aadExtraBytes(direction) {
    if (state.protoVersion >= 2 && state.tunnelId) {
      return concatBytes(textBytes(state.tunnelId), new Uint8Array([0]), textBytes(direction))
    }
    return textBytes(direction)
  }

  function report(message, isError = false) {
    const el = document.getElementById('state')
    if (!el) return
    el.textContent = message
    el.classList.toggle('fail', isError)
  }

  // ───────────────────────── 帧编解码 ─────────────────────────

  let cachedAes = { c2s: null, s2c: null }

  async function aesKey(raw) {
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
  }

  async function loadKeys(c2sRaw, s2cRaw) {
    cachedAes = { c2s: await aesKey(c2sRaw), s2c: await aesKey(s2cRaw) }
    state.keys = { c2s: c2sRaw, s2c: s2cRaw }
  }

  function counterNonce(seq) {
    const nonce = new Uint8Array(12)
    const view = new DataView(nonce.buffer)
    view.setUint32(0, 0)
    view.setBigUint64(4, BigInt(seq))
    return nonce
  }

  async function seal(type, plaintext, direction = 'c2s') {
    const seq = state.seq
    state.seq += 1
    const header = new Uint8Array(6)
    header[0] = 1
    header[1] = type
    new DataView(header.buffer).setUint32(2, seq)
    const aad = concatBytes(header, unb64u(state.sid), aadExtraBytes(direction))
    const key = direction === 'c2s' ? cachedAes.c2s : cachedAes.s2c
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: counterNonce(seq), additionalData: aad, tagLength: 128 },
      key,
      plaintext,
    )
    return concatBytes(header, new Uint8Array(ciphertext))
  }

  async function open(frame) {
    if (frame.length < 6 + 16) throw new Error('帧过短')
    if (frame[0] !== 1) throw new Error(`帧版本不支持: ${frame[0]}`)
    const type = frame[1]
    const seq = new DataView(frame.buffer, frame.byteOffset, frame.byteLength).getUint32(2)
    const header = frame.subarray(0, 6)
    const aad = concatBytes(header, unb64u(state.sid), aadExtraBytes('s2c'))
    const ciphertext = frame.subarray(6)
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: counterNonce(seq), additionalData: aad, tagLength: 128 },
      cachedAes.s2c,
      ciphertext,
    )
    return { type, seq, plaintext: new Uint8Array(plaintext) }
  }

  function lengthPrefixed(frame) {
    const out = new Uint8Array(4 + frame.length)
    new DataView(out.buffer).setUint32(0, frame.length)
    out.set(frame, 4)
    return out
  }

  class FrameReader {
    constructor() {
      this.buffer = new Uint8Array(0)
      this.consumed = 0
    }

    push(chunk) {
      if (chunk && chunk.length) {
        const merged = new Uint8Array(this.buffer.length + chunk.length)
        merged.set(this.buffer)
        merged.set(chunk, this.buffer.length)
        this.buffer = merged
      }
      if (this.buffer.length < 4) return null
      const length = new DataView(this.buffer.buffer, this.buffer.byteOffset, 4).getUint32(0)
      if (length > 64 * 1024 * 1024) throw new Error(`帧过大: ${length}`)
      if (this.buffer.length < 4 + length) return null
      const frame = this.buffer.slice(4, 4 + length)
      this.buffer = this.buffer.subarray(4 + length)
      return frame
    }

    get pending() {
      return this.buffer.length
    }
  }

  // ───────────────────────── E2EE v3 不可导出非对称设备密钥（IndexedDB） ─────────────────────────

  let memoryV3Cred = null

  function v3OriginKey() {
    return location.origin
  }

  function openV3Db() {
    return new Promise((resolve, reject) => {
      if (typeof indexedDB === 'undefined') {
        reject(new Error('indexedDB_unavailable'))
        return
      }
      const req = indexedDB.open(V3_IDB_NAME, 1)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(V3_IDB_STORE)) {
          db.createObjectStore(V3_IDB_STORE, { keyPath: 'id' })
        }
      }
      req.onsuccess = () => resolve(req.result)
      req.onerror = () => reject(req.error || new Error('idb_open_failed'))
    })
  }

  async function loadStoredV3Credential() {
    if (memoryV3Cred && memoryV3Cred.id === v3OriginKey()) return memoryV3Cred
    try {
      const db = await openV3Db()
      const rec = await new Promise((resolve, reject) => {
        const tx = db.transaction(V3_IDB_STORE, 'readonly')
        const req = tx.objectStore(V3_IDB_STORE).get(v3OriginKey())
        req.onsuccess = () => resolve(req.result || null)
        req.onerror = () => reject(req.error)
      })
      db.close()
      if (rec && rec.credId && rec.privateKey) {
        memoryV3Cred = rec
        return rec
      }
    } catch {}
    return null
  }

  async function saveStoredV3Credential(record) {
    const entry = { ...record, id: v3OriginKey() }
    memoryV3Cred = entry
    try {
      const db = await openV3Db()
      await new Promise((resolve, reject) => {
        const tx = db.transaction(V3_IDB_STORE, 'readwrite')
        tx.objectStore(V3_IDB_STORE).put(entry)
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
      db.close()
    } catch {}
    return entry
  }

  async function clearStoredV3Credential() {
    memoryV3Cred = null
    try {
      const db = await openV3Db()
      await new Promise((resolve, reject) => {
        const tx = db.transaction(V3_IDB_STORE, 'readwrite')
        tx.objectStore(V3_IDB_STORE).delete(v3OriginKey())
        tx.oncomplete = () => resolve()
        tx.onerror = () => reject(tx.error)
      })
      db.close()
    } catch {}
  }

  function browserDeviceLabel() {
    const ua = String(navigator.userAgent || '')
    const os = /iPhone|iPad|iPod/i.test(ua) ? 'iOS'
      : (/Android/i.test(ua) ? 'Android'
        : (/Mac OS X/i.test(ua) ? 'macOS'
          : (/Windows/i.test(ua) ? 'Windows' : 'Linux')))
    const br = /Edg\//i.test(ua) ? 'Edge'
      : (/Chrome\//i.test(ua) ? 'Chrome'
        : (/Safari\//i.test(ua) ? 'Safari'
          : (/Firefox\//i.test(ua) ? 'Firefox' : 'Browser')))
    return `${os} ${br}`
  }

  async function deriveSessionAesKeys({ shared, salt, kid, spk, clientPub, sid, tunnelId, useV2 }) {
    const sidBytes = unb64u(sid)
    const info = useV2
      ? concatBytes(
        textBytes('dsh-remote/v2/keys'),
        new Uint8Array([0]),
        textBytes(tunnelId),
        new Uint8Array([0]),
        textBytes(kid),
        unb64u(spk),
        clientPub,
        sidBytes,
      )
      : concatBytes(
        textBytes('dsh-remote/v1/keys'),
        new Uint8Array([0]),
        textBytes(kid),
        unb64u(spk),
        clientPub,
        sidBytes,
      )
    const hkdfKey = await crypto.subtle.importKey('raw', shared, { name: 'HKDF' }, false, ['deriveBits'])
    const okm = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: unb64u(salt), info },
        hkdfKey,
        512,
      ),
    )
    await loadKeys(okm.slice(0, 32), okm.slice(32, 64))
  }

  /** E2EE v3 非对称凭证挑战签名认证：每次使用一次性随机 nonce + 不可导出私钥签名 + ECDH 派生会话密钥。 */
  async function bindV3(cred) {
    const chRes = await rawFetch(
      `${V3_CHALLENGE_ENDPOINT}?credId=${encodeURIComponent(cred.credId)}`,
      { method: 'GET', credentials: 'same-origin', cache: 'no-store' },
    )
    if (chRes.status === 404 || chRes.status === 403) {
      await clearStoredV3Credential()
      const err = new Error('设备凭证已失效或已被吊销，请重新认证配对')
      err.credentialInvalid = true
      throw err
    }
    if (!chRes.ok) throw new Error(`获取 v3 挑战失败: HTTP ${String(chRes.status)}`)
    const ch = await chRes.json()

    const ecdhPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
    const clientPub = new Uint8Array(await crypto.subtle.exportKey('spki', ecdhPair.publicKey))
    const cpkB64 = b64u(clientPub)
    const serverPub = await crypto.subtle.importKey(
      'spki',
      unb64u(ch.spk),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    )
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPub }, ecdhPair.privateKey, 256))

    const ts = Date.now()
    const signPayload = concatBytes(
      textBytes('dsh-remote/v3/auth'),
      new Uint8Array([0]),
      unb64u(ch.nonce),
      new Uint8Array([0]),
      textBytes(ch.tunnelId),
      new Uint8Array([0]),
      textBytes(String(ts)),
      new Uint8Array([0]),
      textBytes(cpkB64),
      new Uint8Array([0]),
      textBytes(ch.spk),
    )
    const sigBuf = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, cred.privateKey, signPayload),
    )

    const bindRes = await rawFetch(V3_BIND_ENDPOINT, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        v: 3,
        credId: cred.credId,
        kid: ch.kid,
        nonce: ch.nonce,
        ts,
        cpk: cpkB64,
        sig: b64u(sigBuf),
        tunnelId: ch.tunnelId,
      }),
    })
    if (bindRes.status === 401 || bindRes.status === 403) {
      let body = null
      try { body = await bindRes.json() } catch {}
      if (body?.error === 'credential_not_found' || body?.error === 'tunnel_mismatch') {
        await clearStoredV3Credential()
        const err = new Error('设备凭证已失效，请重新认证配对')
        err.credentialInvalid = true
        throw err
      }
      throw new Error(`设备签名认证被拒绝：${String(body?.error || bindRes.status)}`)
    }
    if (!bindRes.ok) throw new Error(`v3 绑定失败: HTTP ${String(bindRes.status)}`)
    const result = await bindRes.json()
    state.sid = result.sid
    state.credId = result.credId || cred.credId
    state.pskKid = state.credId
    state.tunnelId = result.tunnelId || ch.tunnelId
    state.protoVersion = 3
    state.authMode = 'credential'
    state.seq = 0
    clearPwKey()
    try { sessionStorage.setItem(SID_STORAGE, result.sid) } catch {}

    await deriveSessionAesKeys({
      shared,
      salt: ch.nonce,
      kid: ch.kid,
      spk: ch.spk,
      clientPub,
      sid: result.sid,
      tunnelId: state.tunnelId,
      useV2: true,
    })
    state.handshakes += 1
    return result
  }

  /**
   * 一次性设备配对并切入 E2EE v3：
   * 在浏览器本地生成 extractable:false 的 ECDSA P-256 密钥对（物理不可导出），仅将公钥 SPKI 上传注册。
   */
  async function pairAndBindV3({ pairCode = null, password = null, psk = null } = {}) {
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false, // 私钥不可导出：直接结构化克隆进 IndexedDB，连 XSS 都读不到明文
      ['sign', 'verify'],
    )
    const pubSpki = b64u(new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey)))
    const label = browserDeviceLabel()
    let pairBody = null

    if (typeof pairCode === 'string' && pairCode.trim().length > 0) {
      pairBody = { pubSpki, pairCode: pairCode.trim(), label }
    } else if (typeof password === 'string' && password.length > 0) {
      const hsRes = await rawFetch(HANDSHAKE_ENDPOINT, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
      if (!hsRes.ok) throw new Error(`握手失败: HTTP ${String(hsRes.status)}`)
      const hs = await hsRes.json()
      if (!hs.pwKdf || !hs.tunnelId) throw new Error('当前网关不支持零知识口令配对')
      const pwKeyBytes = await derivePasswordKeyBytes(
        password,
        hs.pwKdf.salt || `dsh-e2e-pw:${hs.tunnelId}`,
        Number(hs.pwKdf.iterations || 100000),
      )
      const hmacKey = await crypto.subtle.importKey('raw', pwKeyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      const proofInput = concatBytes(
        textBytes('dsh-remote/v2/bind-pw'),
        new Uint8Array([0]),
        textBytes(hs.tunnelId),
        new Uint8Array([0]),
        textBytes(hs.kid),
        new Uint8Array([0]),
        textBytes(hs.spk),
        new Uint8Array([0]),
        textBytes(pubSpki),
        new Uint8Array([0]),
        unb64u(hs.nonce),
      )
      const proof = b64u(new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, proofInput)))
      pairBody = {
        auth: 'password',
        pubSpki,
        kid: hs.kid,
        nonce: hs.nonce,
        tunnelId: hs.tunnelId,
        proof,
        label,
      }
    } else if (typeof psk === 'string' && psk.length > 0) {
      const hsRes = await rawFetch(HANDSHAKE_ENDPOINT, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
      if (!hsRes.ok) throw new Error(`握手失败: HTTP ${String(hsRes.status)}`)
      const hs = await hsRes.json()
      const hmacKey = await crypto.subtle.importKey('raw', unb64u(psk), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
      const proofInput = concatBytes(
        textBytes('dsh-remote/v2/bind'),
        new Uint8Array([0]),
        textBytes(hs.tunnelId),
        new Uint8Array([0]),
        textBytes(hs.kid),
        new Uint8Array([0]),
        textBytes(hs.spk),
        new Uint8Array([0]),
        textBytes(pubSpki),
        new Uint8Array([0]),
        unb64u(hs.nonce),
      )
      const proof = b64u(new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, proofInput)))
      pairBody = {
        auth: 'psk',
        pubSpki,
        kid: hs.kid,
        nonce: hs.nonce,
        tunnelId: hs.tunnelId,
        proof,
        label,
      }
    } else {
      throw new Error('缺少配对凭据')
    }

    const pairRes = await rawFetch(V3_PAIR_ENDPOINT, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(pairBody),
    })
    if (pairRes.status === 429) {
      let body = null
      try { body = await pairRes.json() } catch {}
      const sec = Number(body?.retryAfterSec || 30)
      const err = new Error(body?.hint || `密码错误次数过多，请等待 ${sec} 秒后重试`)
      err.cooldownSec = sec
      throw err
    }
    if (pairRes.status === 401) {
      let body = null
      try { body = await pairRes.json() } catch {}
      const sec = Number(body?.cooldownSec || body?.retryAfterSec || 0)
      const err = new Error(body?.hint || (pairCode ? '一次性配对码无效或已过期' : '连接密码错误，请重新输入'))
      if (sec > 0) err.cooldownSec = sec
      throw err
    }
    if (!pairRes.ok) throw new Error(`设备配对失败: HTTP ${String(pairRes.status)}`)
    const paired = await pairRes.json()
    const saved = await saveStoredV3Credential({
      credId: paired.credId,
      tunnelId: paired.tunnelId,
      pubSpki,
      privateKey: kp.privateKey,
      publicKey: kp.publicKey,
      pairedAt: Date.now(),
    })
    // 清除旧版可复用凭据（密码派生键与 PSK），彻底切入不可导出私钥模式
    clearPwKey()
    return bindV3(saved)
  }

  // ───────────────────────── 握手 / 绑定 ─────────────────────────

  async function bind({ password = null, pairCode = null } = {}) {
    // 1) 显式一次性配对码：直接生成不可导出 ECDSA 私钥并注册公钥
    if (typeof pairCode === 'string' && pairCode.trim().length > 0) {
      return pairAndBindV3({ pairCode })
    }

    // 2) 优先使用 IndexedDB 中已配对的不可导出 ECDSA P-256 设备私钥（无密码、无 bearer token）
    if (!password) {
      const storedCred = await loadStoredV3Credential()
      if (storedCred) {
        try {
          return await bindV3(storedCred)
        } catch (err) {
          if (!err || !err.credentialInvalid) throw err
        }
      }
    }

    // 3) 首次输入连接密码：自动在本地生成不可导出 ECDSA P-256 密钥对并完成 v3 配对（明文密码永不存储）
    if (typeof password === 'string' && password.length > 0) {
      try {
        return await pairAndBindV3({ password })
      } catch (err) {
        // 429 冷却或 401 密码错误直接抛出；仅当老服务端不支持 v3 (404/405) 时降级 v2
        if (err && (err.cooldownSec || /密码错误|冷却/.test(String(err.message || '')))) throw err
        if (!/HTTP (404|405|501)/.test(String(err?.message || ''))) throw err
      }
    }

    const handshake = await rawFetch(HANDSHAKE_ENDPOINT, { method: 'GET', credentials: 'same-origin', cache: 'no-store' })
    if (!handshake.ok) throw new Error(`握手失败: HTTP ${String(handshake.status)}`)
    const challenge = await handshake.json()
    const useV2 = Number(challenge.protoMax || 1) >= 2 && typeof challenge.tunnelId === 'string' && challenge.tunnelId.length > 0
    const tunnelId = useV2 ? challenge.tunnelId : null

    let authMode = 'psk'
    let secretKeyBytes = null
    if (typeof password === 'string' && password.length > 0) {
      if (!useV2 || !challenge.pwKdf) throw new Error('当前网关不支持零知识口令解锁')
      authMode = 'password'
      secretKeyBytes = await derivePasswordKeyBytes(
        password,
        challenge.pwKdf.salt || `dsh-e2e-pw:${tunnelId}`,
        Number(challenge.pwKdf.iterations || 100000),
      )
      storePwKey(b64u(secretKeyBytes), tunnelId)
    } else {
      const psk = currentPsk()
      if (psk) {
        // 服务端支持 v3 时，持有 #k= 链接也自动升级为不可导出非对称设备凭证
        if (Number(challenge.protoMax || 1) >= 3) {
          try {
            return await pairAndBindV3({ psk })
          } catch {}
        }
        authMode = 'psk'
        secretKeyBytes = unb64u(psk)
      } else {
        const savedPwKey = useV2 ? currentPwKey(tunnelId) : null
        if (savedPwKey) {
          authMode = 'password'
          secretKeyBytes = unb64u(savedPwKey)
        } else {
          throw new Error('需要设备配对或密码认证')
        }
      }
    }

    const keyPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
    const clientPub = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))
    const serverPub = await crypto.subtle.importKey(
      'spki',
      unb64u(challenge.spk),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    )
    const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPub }, keyPair.privateKey, 256))
    const hmacKey = await crypto.subtle.importKey('raw', secretKeyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    const proofInput = useV2
      ? concatBytes(
        textBytes(authMode === 'password' ? 'dsh-remote/v2/bind-pw' : 'dsh-remote/v2/bind'),
        new Uint8Array([0]),
        textBytes(tunnelId),
        new Uint8Array([0]),
        textBytes(challenge.kid),
        new Uint8Array([0]),
        textBytes(challenge.spk),
        new Uint8Array([0]),
        textBytes(b64u(clientPub)),
        new Uint8Array([0]),
        unb64u(challenge.nonce),
      )
      : concatBytes(
        textBytes('dsh-remote/v1/bind'),
        new Uint8Array([0]),
        textBytes(challenge.kid),
        new Uint8Array([0]),
        textBytes(challenge.spk),
        new Uint8Array([0]),
        textBytes(b64u(clientPub)),
        new Uint8Array([0]),
        unb64u(challenge.nonce),
      )
    const proof = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, proofInput))

    const bindPayload = useV2
      ? {
        v: 2,
        auth: authMode,
        tunnelId,
        kid: challenge.kid,
        cpk: b64u(clientPub),
        nonce: challenge.nonce,
        proof: b64u(proof),
      }
      : {
        v: 1,
        kid: challenge.kid,
        cpk: b64u(clientPub),
        nonce: challenge.nonce,
        proof: b64u(proof),
      }

    const response = await rawFetch(BIND_ENDPOINT, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(bindPayload),
    })
    if (response.status === 429) {
      let body = null
      try { body = await response.json() } catch {}
      const sec = Number(body?.retryAfterSec || 30)
      const err = new Error(body?.hint || `密码错误次数过多，请等待 ${sec} 秒后重试`)
      err.cooldownSec = sec
      throw err
    }
    if (response.status === 401) {
      let body = null
      try { body = await response.json() } catch {}
      if (authMode === 'password') {
        clearPwKey()
        const sec = Number(body?.cooldownSec || body?.retryAfterSec || 0)
        const err = new Error(body?.hint || '连接密码错误，请重新输入')
        if (sec > 0) err.cooldownSec = sec
        throw err
      }
      const code = String(body?.error || '').trim()
      if (code === 'not_paired' || code === 'unverified' || code === 'pair_required'
        || code === 'credential_not_found' || code === 'tunnel_mismatch') {
        // 401 在这里真正的含义是「这台客户端没有被主机授权/配对」，不是访问密钥被轮换。
        const err = new Error('本机尚未在该主机完成设备配对（E2EE 401），请在主机「远程」面板重新配对后再连接')
        err.credentialInvalid = true
        throw err
      }
      const rejected = new Error(`主机拒绝了本机的访问凭据（401${code ? ` ${code}` : ''}），请重新配对或在主机端重新授权`)
      rejected.credentialInvalid = true
      throw rejected
    }
    if (!response.ok) throw new Error(`绑定失败: HTTP ${String(response.status)}`)
    const result = await response.json()
    state.sid = result.sid
    state.pskKid = result.pskKid ?? null
    state.tunnelId = useV2 ? (result.tunnelId || tunnelId) : null
    state.protoVersion = useV2 ? 2 : 1
    state.authMode = authMode
    state.seq = 0
    try {
      sessionStorage.setItem(SID_STORAGE, result.sid)
    } catch {}

    const sidBytes = unb64u(result.sid)
    const info = useV2
      ? concatBytes(
        textBytes('dsh-remote/v2/keys'),
        new Uint8Array([0]),
        textBytes(state.tunnelId),
        new Uint8Array([0]),
        textBytes(challenge.kid),
        unb64u(challenge.spk),
        clientPub,
        sidBytes,
      )
      : concatBytes(
        textBytes('dsh-remote/v1/keys'),
        new Uint8Array([0]),
        textBytes(challenge.kid),
        unb64u(challenge.spk),
        clientPub,
        sidBytes,
      )
    const hkdfKey = await crypto.subtle.importKey('raw', shared, { name: 'HKDF' }, false, ['deriveBits'])
    const okm = new Uint8Array(
      await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: unb64u(challenge.nonce), info },
        hkdfKey,
        512,
      ),
    )
    await loadKeys(okm.slice(0, 32), okm.slice(32, 64))
    state.handshakes += 1
    return result
  }

  function ensureSession() {
    if (state.keys && state.sid) return Promise.resolve()
    if (state.bindReady) return state.bindReady
    state.bindReady = bind()
      .catch((error) => {
        state.bindReady = null
        throw error
      })
      .then((result) => {
        state.bindReady = null
        return result
      })
    return state.bindReady
  }

  function rawFetch(input, init) {
    return originalFetch(input, init)
  }

  /** 401 → 重新绑定一次并重试。 */
  async function withSession(fn) {
    await ensureSession()
    try {
      return await fn()
    } catch (error) {
      if (error && error.__dshUnauthorized) {
        state.keys = null
        state.sid = null
        await ensureSession()
        return fn()
      }
      throw error
    }
  }

  // ───────────────────────── fetch ─────────────────────────

  const originalFetch = window.fetch.bind(window)
  const originalWebSocket = window.WebSocket
  const originalEventSource = window.EventSource

  function applyRenew(payload) {
    if (!payload || typeof payload.psk !== 'string') return
    storePsk(payload.psk, payload.kid)
    state.pskKid = payload.kid ?? state.pskKid
  }

  async function readRequestBody(request) {
    if (request.method === 'GET' || request.method === 'HEAD') return { bytes: null, contentType: null }
    if (!request.body) return { bytes: null, contentType: request.headers.get('content-type') }
    const buffer = await request.arrayBuffer()
    return { bytes: new Uint8Array(buffer), contentType: request.headers.get('content-type') }
  }

  function headersToObject(headers) {
    const out = {}
    headers.forEach((value, name) => {
      const key = name.toLowerCase()
      if (key === 'content-length' || key === 'connection' || key === 'host' || key === 'cookie') return
      if (key.startsWith('x-dsh-')) return
      out[key] = value
    })
    return out
  }

  async function e2eFetch(request) {
    const url = new URL(request.url)
    return withSession(async () => {
      const { bytes, contentType } = await readRequestBody(request)
      const headers = headersToObject(request.headers)
      if (contentType) headers['content-type'] = contentType
      const envelope = {
        v: 1,
        m: request.method,
        p: `${url.pathname}${url.search}`,
        h: headers,
        b: bytes && bytes.length > 0 ? b64u(bytes) : null,
        ...(SUPPORTS_GZIP ? { z: 'gzip' } : {}),
      }
      const frame = await seal(FRAME_DATA, textBytes(JSON.stringify(envelope)), 'c2s')
      const response = await rawFetch(E2E_ENDPOINT, {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'content-type': 'application/octet-stream' },
        body: lengthPrefixed(frame),
        signal: request.signal,
      })
      if (response.status === 401) {
        const error = new Error('relay session expired')
        error.__dshUnauthorized = true
        throw error
      }
      if (!response.ok || !response.body) throw new Error(`relay HTTP ${String(response.status)}`)

      const reader = response.body.getReader()
      const frames = new FrameReader()
      let meta = null
      let closed = false

      const pullFrame = async () => {
        for (;;) {
          const ready = frames.push(null)
          if (ready) return ready
          const { value, done } = await reader.read()
          if (done) return null
          const parsed = frames.push(value)
          if (parsed) return parsed
          const frame = frames.push(null)
          if (frame) return frame
        }
      }

      const first = await pullFrame()
      if (!first) throw new Error('relay 未返回响应帧')
      const opened = await open(first)
      if (opened.type !== FRAME_CONTROL) throw new Error('响应缺少元数据帧')
      meta = JSON.parse(decoder.decode(opened.plaintext))
      if (meta.renew) applyRenew(meta.renew)
      if (meta.t === 'error') throw new Error(meta.message || 'relay error')

      const stream = new ReadableStream({
        async pull(controller) {
          if (closed) return
          for (;;) {
            const frame = await pullFrame()
            if (!frame) {
              closed = true
              controller.close()
              return
            }
            const item = await open(frame)
            if (item.type === FRAME_DATA) {
              controller.enqueue(item.plaintext)
              return
            }
            if (item.type === FRAME_CONTROL) {
              try {
                const control = JSON.parse(decoder.decode(item.plaintext))
                if (control.renew) applyRenew(control.renew)
                if (control.t === 'error') {
                  closed = true
                  controller.error(new Error(control.message || 'relay error'))
                  return
                }
              } catch {}
              continue
            }
            if (item.type === FRAME_CLOSE) {
              closed = true
              controller.close()
              return
            }
          }
        },
        cancel(reason) {
          closed = true
          try {
            reader.cancel(reason)
          } catch {}
        },
      })

      const responseHeaders = new Headers()
      for (const [name, value] of Object.entries(meta.h || {})) {
        if (Array.isArray(value)) for (const item of value) responseHeaders.append(name, item)
        else if (value !== undefined && value !== null) responseHeaders.set(name, String(value))
      }
      const bodyStream = (meta.z === 'gzip' && SUPPORTS_GZIP)
        ? stream.pipeThrough(new DecompressionStream('gzip'))
        : stream
      return new Response(request.method === 'HEAD' ? null : bodyStream, {
        status: meta.s,
        statusText: '',
        headers: responseHeaders,
      })
    })
  }

  window.fetch = function shimFetch(input, init) {
    let request
    try {
      request = new Request(input, init)
    } catch {
      return originalFetch(input, init)
    }
    let url
    try {
      url = new URL(request.url, location.href)
    } catch {
      return originalFetch(input, init)
    }
    if (url.origin !== location.origin) return originalFetch(input, init)
    if (url.pathname.startsWith(E2E_PREFIX) || request.method === 'OPTIONS') return originalFetch(input, init)
    return e2eFetch(request)
  }

  // ───────────────────────── WebSocket ─────────────────────────

  class RemoteWebSocket extends EventTarget {
    static CONNECTING = 0
    static OPEN = 1
    static CLOSING = 2
    static CLOSED = 3

    constructor(url, protocols) {
      super()
      this.url = String(url)
      this.protocol = ''
      this.readyState = RemoteWebSocket.CONNECTING
      this.binaryType = 'blob'
      this.onopen = null
      this.onmessage = null
      this.onerror = null
      this.onclose = null
      this.#target = new URL(this.url, location.href)
      this.#protocols = protocols
      this.#queue = []
      this.#init()
    }

    #target
    #socket = null
    #queue = []
    #ready = false
    #reader = new FrameReader()
    #closed = false
    #chain = Promise.resolve()
    #protocols

    async #init() {
      try {
        await ensureSession()
      } catch (error) {
        this.#fail(error)
        return
      }
      const wsUrl = new URL(WS_ENDPOINT, location.href)
      wsUrl.protocol = wsUrl.protocol === 'https:' ? 'wss:' : 'ws:'
      const socket = new originalWebSocket(wsUrl.href, this.#protocols)
      this.#socket = socket
      socket.binaryType = 'arraybuffer'
      socket.onopen = async () => {
        try {
          const init = {
            t: 'init',
            p: `${this.#target.pathname}${this.#target.search}`,
            h: { origin: location.origin },
            ...(SUPPORTS_GZIP ? { z: 'gzip' } : {}),
          }
          const frame = await seal(FRAME_CONTROL, textBytes(JSON.stringify(init)), 'c2s')
          socket.send(lengthPrefixed(frame))
          this.#ready = true
          this.readyState = RemoteWebSocket.OPEN
          this.#emit('open', new Event('open'))
          for (const item of this.#queue.splice(0)) this.send(item.data)
        } catch (error) {
          this.#fail(error)
        }
      }
      socket.onmessage = (event) => {
        this.#chain = this.#chain.then(() => this.#onData(event.data)).catch((error) => this.#fail(error))
      }
      socket.onerror = () => this.#fail(new Error('relay WebSocket error'))
      socket.onclose = (event) => this.#finish(event.code, event.reason)
    }

    #emit(type, event) {
      const handler = this[`on${type}`]
      if (typeof handler === 'function') {
        try {
          handler.call(this, event)
        } catch (error) {
          console.error('[dsh-remote] ws handler error', error)
        }
      }
      this.dispatchEvent(event)
    }

    #fail(error) {
      if (this.#closed) return
      this.#closed = true
      this.readyState = RemoteWebSocket.CLOSED
      const event = new Event('error')
      event.error = error
      event.message = String(error?.message ?? error)
      this.#emit('error', event)
      this.#finish(1006, 'relay error')
    }

    #finish(code, reason) {
      if (this.readyState === RemoteWebSocket.CLOSED) return
      this.#closed = true
      this.readyState = RemoteWebSocket.CLOSED
      const event = new CloseEvent('close', { code, reason: String(reason ?? ''), wasClean: code !== 1006 })
      this.#emit('close', event)
    }

    async #onData(data) {
      const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(await data.arrayBuffer())
      const queue = []
      try {
        const first = this.#reader.push(bytes)
        if (first) queue.push(first)
        for (;;) {
          const next = this.#reader.push(null)
          if (!next) break
          queue.push(next)
        }
      } catch (error) {
        this.#fail(error)
        return
      }
      for (const frame of queue) {
        await this.#handleFrame(frame)
        if (this.#closed) return
      }
    }

    async #handleFrame(frame) {
      let opened
      try {
        opened = await open(frame)
      } catch (error) {
        this.#fail(error)
        return
      }
      if (opened.type === FRAME_CONTROL) {
        try {
          const control = JSON.parse(decoder.decode(opened.plaintext))
          if (control.renew) applyRenew(control.renew)
          if (control.t === 'close') this.#finish(control.code ?? 1000, control.reason ?? '')
          if (control.t === 'error') this.#fail(new Error(control.message || 'relay error'))
        } catch {}
        return
      }
      if (opened.type !== FRAME_DATA) return
      const rawOpcode = opened.plaintext[0]
      const isCompressed = Boolean(rawOpcode & WS_GZIP_FLAG)
      const opcode = rawOpcode & 0x0f
      let payload = opened.plaintext.slice(1)
      if (isCompressed && SUPPORTS_GZIP) {
        const decompressed = await new Response(
          new Blob([payload]).stream().pipeThrough(new DecompressionStream('gzip')),
        ).arrayBuffer()
        payload = new Uint8Array(decompressed)
      }
      let value
      if (opcode === 0x1) value = decoder.decode(payload)
      else if (this.binaryType === 'arraybuffer') value = payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength)
      else value = new Blob([payload])
      this.#emit('message', new MessageEvent('message', { data: value }))
    }

    send(data) {
      if (this.readyState === RemoteWebSocket.CONNECTING || !this.#ready) {
        this.#queue.push({ data })
        return
      }
      if (this.readyState !== RemoteWebSocket.OPEN) throw new Error('WebSocket 已关闭')
      let opcode = 0x1
      let payload
      if (typeof data === 'string') {
        payload = textBytes(data)
      } else if (data instanceof Blob) {
        opcode = 0x2
        data.arrayBuffer().then((buffer) => this.#sendBinary(new Uint8Array(buffer)))
        return
      } else if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
        opcode = 0x2
        payload = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      } else {
        opcode = 0x1
        payload = textBytes(String(data))
      }
      this.#sendBinary(payload, opcode)
    }

    #sendBinary(payload, opcode = 0x2) {
      const plaintext = concatBytes(new Uint8Array([opcode]), payload)
      seal(FRAME_DATA, plaintext, 'c2s')
        .then((frame) => this.#socket && this.#socket.readyState === 1 && this.#socket.send(lengthPrefixed(frame)))
        .catch((error) => this.#fail(error))
    }

    close(code = 1000, reason = '') {
      if (this.readyState === RemoteWebSocket.CLOSED || this.readyState === RemoteWebSocket.CLOSING) return
      this.readyState = RemoteWebSocket.CLOSING
      const socket = this.#socket
      if (socket && socket.readyState === 1) {
        seal(FRAME_CONTROL, textBytes(JSON.stringify({ t: 'close' })), 'c2s')
          .then((frame) => socket.send(lengthPrefixed(frame)))
          .catch(() => {})
      }
      setTimeout(() => {
        try {
          socket?.close(code, reason)
        } catch {}
        this.#finish(code, reason)
      }, 50)
    }
  }

  RemoteWebSocket.prototype.CONNECTING = 0
  RemoteWebSocket.prototype.OPEN = 1
  RemoteWebSocket.prototype.CLOSING = 2
  RemoteWebSocket.prototype.CLOSED = 3

  const wsStats = { shimmed: 0, passthrough: 0, lastUrl: null, lastError: null }
  window.WebSocket = function shimWebSocket(url, protocols) {
    try {
      const target = new URL(String(url), location.href)
      wsStats.lastUrl = target.href
      // ws:/wss: 与 http:/https: 的 origin 不同，需按 host 比较
      const sameHost = target.host === location.host
      const httpish = ['http:', 'https:', 'ws:', 'wss:'].includes(target.protocol)
      if (sameHost && httpish && !target.pathname.startsWith(E2E_PREFIX)) {
        wsStats.shimmed += 1
        return new RemoteWebSocket(url, protocols)
      }
    } catch (error) {
      wsStats.lastError = String(error?.message ?? error)
    }
    wsStats.passthrough += 1
    return new originalWebSocket(url, protocols)
  }
  window.WebSocket.prototype = originalWebSocket.prototype
  Object.assign(window.WebSocket, {
    CONNECTING: 0,
    OPEN: 1,
    CLOSING: 2,
    CLOSED: 3,
  })

  // ───────────────────────── EventSource ─────────────────────────

  class RemoteEventSource extends EventTarget {
    constructor(url, options = {}) {
      super()
      this.url = String(url)
      this.readyState = 0
      this.onmessage = null
      this.onerror = null
      this.onopen = null
      this.#options = options
      this.#start()
    }

    #options
    #controller = null
    #buffer = ''

    async #start() {
      const target = new URL(this.url, location.href)
      try {
        this.#controller = new AbortController()
        const response = await window.fetch(target.href, {
          method: 'GET',
          headers: { accept: 'text/event-stream', ...(this.#options.headers || {}) },
          signal: this.#controller.signal,
          cache: 'no-store',
        })
        if (!response.ok || !response.body) throw new Error(`EventSource HTTP ${String(response.status)}`)
        this.readyState = 1
        this.dispatchEvent(new Event('open'))
        const reader = response.body.getReader()
        const textDecoder = new TextDecoder()
        for (;;) {
          const { value, done } = await reader.read()
          if (done) break
          this.#buffer += textDecoder.decode(value, { stream: true })
          let index
          while ((index = this.#buffer.indexOf('\n\n')) !== -1) {
            const chunk = this.#buffer.slice(0, index)
            this.#buffer = this.#buffer.slice(index + 2)
            this.#dispatchChunk(chunk)
          }
        }
        this.readyState = 2
      } catch (error) {
        if (this.#controller?.signal.aborted) return
        this.readyState = 2
        const event = new Event('error')
        event.message = String(error?.message ?? error)
        this.dispatchEvent(event)
      }
    }

    #dispatchChunk(chunk) {
      let event = 'message'
      let data = ''
      for (const line of chunk.split('\n')) {
        if (line.startsWith('event:')) event = line.slice(6).trim()
        else if (line.startsWith('data:')) data += `${line.slice(5).trim()}\n`
      }
      if (data.endsWith('\n')) data = data.slice(0, -1)
      const message = new MessageEvent(event, { data })
      const handler = this[`on${event}`]
      if (typeof handler === 'function') handler.call(this, message)
      this.dispatchEvent(message)
    }

    close() {
      this.readyState = 2
      this.#controller?.abort()
    }
  }

  if (originalEventSource) {
    window.EventSource = function shimEventSource(url, options) {
      try {
        const target = new URL(String(url), location.href)
        if (target.origin === location.origin && !target.pathname.startsWith(E2E_PREFIX)) {
          return new RemoteEventSource(url, options)
        }
      } catch {}
      return new originalEventSource(url, options)
    }
    window.EventSource.prototype = originalEventSource.prototype
  }

  // ───────────────────────── 启动 ─────────────────────────

  function readQueryPairCode() {
    try {
      const sp = new URLSearchParams(location.search)
      const raw = sp.get('pair') || sp.get('pairCode') || ''
      return raw.trim() || null
    } catch {
      return null
    }
  }

  function stripPairFromUrl() {
    try {
      const u = new URL(location.href)
      if (u.searchParams.has('pair') || u.searchParams.has('pairCode')) {
        u.searchParams.delete('pair')
        u.searchParams.delete('pairCode')
        history.replaceState(null, '', u.pathname + u.search + u.hash)
      }
    } catch {}
  }

  async function boot() {
    const psk = currentPsk()
    const queryPairCode = readQueryPairCode()
    const pwForm = document.getElementById('pw-form')
    if (pwForm) {
      let cooldownTimer = null
      const startCooldown = (seconds, btn, input) => {
        if (cooldownTimer) clearInterval(cooldownTimer)
        let left = Math.max(1, Math.ceil(Number(seconds) || 30))
        if (btn) btn.disabled = true
        if (input) input.disabled = true
        const tick = () => {
          if (left <= 0) {
            clearInterval(cooldownTimer)
            cooldownTimer = null
            if (btn) btn.disabled = false
            if (input) { input.disabled = false; input.focus() }
            report('冷却结束，请重新输入连接密码或配对码。', false)
            return
          }
          report(`密码错误次数过多，请冷却 ${left} 秒后再试…`, true)
          left -= 1
        }
        tick()
        cooldownTimer = setInterval(tick, 1000)
      }
      pwForm.addEventListener('submit', async (event) => {
        event.preventDefault()
        if (cooldownTimer) return
        const input = document.getElementById('pw-input')
        const btn = document.getElementById('pw-btn')
        const value = input ? String(input.value || '').trim() : ''
        if (!value) {
          report('请输入连接密码或一次性配对码', true)
          return
        }
        if (btn) btn.disabled = true
        report('正在本地生成不可导出 ECDSA 设备私钥并建立 E2EE v3 加密会话…')
        try {
          state.keys = null
          state.sid = null
          if (value.startsWith('pair:')) {
            await bind({ pairCode: value.slice(5).trim() })
          } else {
            try {
              await bind({ password: value })
            } catch (pwErr) {
              // 若用户输入的是直接复制的一次性配对码（22 位 base64url 且无冷却提示），自动尝试配对码通道
              if (!pwErr?.cooldownSec && /^[A-Za-z0-9_-]{18,48}$/.test(value)) {
                try {
                  await bind({ pairCode: value })
                } catch {
                  throw pwErr
                }
              } else {
                throw pwErr
              }
            }
          }
          report('设备非对称密钥配对完成，正在进入…')
          location.replace('/')
        } catch (error) {
          if (error && Number(error.cooldownSec) > 0) {
            startCooldown(error.cooldownSec, btn, input)
          } else {
            report(`解锁失败：${String(error?.message ?? error)}`, true)
            if (btn) btn.disabled = false
          }
        }
      })
    }

    if (queryPairCode) {
      stripPairFromUrl()
      report('正在通过一次性配对码生成不可导出 ECDSA 私钥并注册公钥…')
      try {
        await bind({ pairCode: queryPairCode })
        report('设备配对并加密解锁成功，正在进入…')
        location.replace('/')
        return
      } catch (error) {
        report(`配对失败：${String(error?.message ?? error)}`, true)
        return
      }
    }

    const storedV3 = await loadStoredV3Credential()

    if (document.getElementById('state')) {
      const hasPwKey = Boolean(currentPwKey(null))
      if (!storedV3 && !psk && !hasPwKey) {
        report(pwForm ? '请输入连接密码（或一次性配对码）完成本设备非对称密钥配对。' : '需要一次性配对码或完整加密链接打开。', !pwForm)
        return
      }
      report(storedV3 ? '正在使用本机不可导出 ECDSA 私钥完成随机挑战签名认证…' : '正在建立端到端加密会话…')
      try {
        await ensureSession()
        report('已加密解锁，正在进入…')
        location.replace('/')
      } catch (error) {
        report(`解锁失败：${String(error?.message ?? error)}`, true)
      }
      return
    }
    if (!storedV3 && !psk && !currentPwKey(null)) return
    ensureSession().catch((error) => {
      console.warn('[dsh-remote] session failed', error)
    })
  }

  window.__DSH_REMOTE__ = {
    state,
    version: 3,
    wsStats,
    bind: ensureSession,
    bindWithPassword: (password) => bind({ password }),
    pairWithCode: (pairCode) => bind({ pairCode }),
    clearCredential: clearStoredV3Credential,
    credId: () => state.credId,
    pskKid: () => state.pskKid,
    tunnelId: () => state.tunnelId,
    protoVersion: () => state.protoVersion,
    handshakes: () => state.handshakes,
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, { once: true })
  else boot()
})()