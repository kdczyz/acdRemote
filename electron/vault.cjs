'use strict'

/**
 * macOS 桌面端的账号身份保险库。
 *
 * 设备 agentSecret 是可直接接入中继的长期凭据，不能以明文 JSON 留在磁盘上。
 * Electron safeStorage 在 macOS 上把加密密钥保存在系统钥匙串中，本模块仅把密文
 * 写入应用数据目录。旧的 gateway-identity.json 会在成功加密后删除，避免明文副本残留。
 */
const fs = require('node:fs')
const path = require('node:path')

const VAULT_FILE = 'identity.vault.json'
const LEGACY_FILE = 'gateway-identity.json'
const VAULT_SCHEME = 'electron-safe-storage-v1'

function isUsableIdentity(value) {
  if (!value || typeof value !== 'object') return false
  if (!String(value.gatewayUrl || '').trim()) return false
  if (String(value.hostId || '').trim() && String(value.secret || '').trim()) return true
  if (value.version === 2 || value.kind === 'account') {
    const hasSession = Boolean(String(value.sessionCookie || '').trim())
    const hasRemotes = Boolean(value.remotes && typeof value.remotes === 'object' && Object.keys(value.remotes).length > 0)
    return hasSession || hasRemotes
  }
  return false
}

function readJson(file) {
  try {
    const stat = fs.statSync(file)
    if (!stat.isFile() || stat.size > 512 * 1024) return null
    return JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch {
    return null
  }
}

function writeJsonAtomic(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
  try {
    fs.renameSync(tmp, file)
  } catch (error) {
    try { fs.rmSync(tmp, { force: true }) } catch {}
    throw error
  }
  try { fs.chmodSync(file, 0o600) } catch {}
}

function normalizeBackend(platform, backend) {
  if (platform === 'darwin') return 'macos-keychain'
  if (platform === 'win32') return 'windows-dpapi'
  if (backend === 'gnome_libsecret' || backend === 'kwallet' || backend === 'kwallet5' || backend === 'kwallet6') {
    return 'linux-keyring'
  }
  return 'system-keychain'
}

function createIdentityVault({ homeDir, safeStorage, platform = process.platform, logger = console } = {}) {
  if (!homeDir) throw new Error('identity vault requires homeDir')
  const vaultPath = path.join(homeDir, 'state', VAULT_FILE)
  const legacyPath = path.join(homeDir, 'state', LEGACY_FILE)
  let lastError = ''
  let lastAvailability = null

  const secureStorage = safeStorage || {
    isEncryptionAvailable: () => false,
    encryptString: () => { throw new Error('secure storage unavailable') },
    decryptString: () => { throw new Error('secure storage unavailable') },
  }

  function encryptionAvailable() {
    try {
      lastAvailability = Boolean(secureStorage.isEncryptionAvailable())
      return lastAvailability
    } catch (error) {
      lastError = String(error?.message || error)
      lastAvailability = false
      return false
    }
  }

  function backendName() {
    let backend = ''
    try { backend = String(secureStorage.getSelectedStorageBackend?.() || '') } catch {}
    return normalizeBackend(platform, backend)
  }

  function readLegacy(file = legacyPath) {
    const parsed = readJson(file)
    return isUsableIdentity(parsed) ? parsed : null
  }

  function save(identity) {
    if (!isUsableIdentity(identity)) throw new Error('设备身份缺少必要字段，无法保存到钥匙串')
    if (!encryptionAvailable()) {
      const reason = lastError || '系统安全存储不可用'
      throw new Error(`无法使用 macOS 钥匙串安全保存账号凭据：${reason}`)
    }
    let encrypted
    try {
      encrypted = secureStorage.encryptString(JSON.stringify(identity))
    } catch (error) {
      lastError = String(error?.message || error)
      throw new Error(`macOS 钥匙串加密失败：${lastError}`)
    }
    if (!Buffer.isBuffer(encrypted) && !(encrypted instanceof Uint8Array)) {
      throw new Error('macOS 钥匙串返回了无效的密文')
    }
    writeJsonAtomic(vaultPath, {
      version: 1,
      scheme: VAULT_SCHEME,
      backend: backendName(),
      data: Buffer.from(encrypted).toString('base64'),
      updatedAt: Date.now(),
    })
    // 只有密文成功落盘后才移除旧明文，失败时仍保留可回退的身份文件。
    try { fs.rmSync(legacyPath, { force: true }) } catch {}
    lastError = ''
    return identity
  }

  function load() {
    if (fs.existsSync(vaultPath)) {
      try {
        const payload = readJson(vaultPath)
        if (payload?.version !== 1 || payload?.scheme !== VAULT_SCHEME || typeof payload?.data !== 'string') {
          throw new Error('凭据保险库格式不受支持')
        }
        if (!encryptionAvailable()) throw new Error(lastError || '系统安全存储不可用')
        const plaintext = secureStorage.decryptString(Buffer.from(payload.data, 'base64'))
        const identity = JSON.parse(plaintext)
        if (!isUsableIdentity(identity)) throw new Error('解密后的设备身份无效')
        return identity
      } catch (error) {
        lastError = String(error?.message || error)
        logger?.warn?.(`[acdRemote:vault] 读取钥匙串凭据失败: ${lastError}`)
        return null
      }
    }
    // 兼容升级：调用方尚未迁移时仍可读取旧文件，但不会把旧文件当成已完成加密存储。
    return readLegacy()
  }

  function clear() {
    try { fs.rmSync(vaultPath, { force: true }) } catch (error) { lastError = String(error?.message || error) }
    try { fs.rmSync(legacyPath, { force: true }) } catch {}
  }

  /**
   * 把指定旧身份文件迁入保险库。成功写入密文后删除旧明文；失败时保留旧文件。
   */
  function importLegacy(file = legacyPath) {
    const identity = readLegacy(file)
    if (!identity) return false
    save(identity)
    if (path.resolve(file) !== path.resolve(legacyPath)) {
      try { fs.rmSync(file, { force: true }) } catch {}
    }
    return true
  }

  function status() {
    const legacyPlaintext = fs.existsSync(legacyPath)
    return {
      // 只报告已完成的检查结果。首次渲染状态时不能访问钥匙串，否则
      // ad-hoc/开发构建可能在后台启动阶段弹出授权框并阻塞主进程。
      available: lastAvailability,
      verified: lastAvailability !== null,
      backend: normalizeBackend(platform),
      encrypted: fs.existsSync(vaultPath),
      legacyPlaintext,
      error: lastError,
    }
  }

  return { kind: 'vault', load, save, clear, importLegacy, status }
}

module.exports = {
  VAULT_FILE,
  LEGACY_FILE,
  VAULT_SCHEME,
  createIdentityVault,
  isUsableIdentity,
  normalizeBackend,
}
