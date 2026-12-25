import assert from 'node:assert/strict'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { createRequire } from 'node:module'

import { clearIdentity, configureManualRelay, loadIdentity } from '../src/auth.mjs'

const require = createRequire(import.meta.url)
const { createIdentityVault } = require('../electron/vault.cjs')
const { prepareDesktopHome } = require('../electron/desktop-home.cjs')
const { normalizeWindowPosition, windowStateFrom } = require('../electron/desktop-state.cjs')

function makeTmpDir(prefix = 'acd-mac-client-') {
  return mkdtempSync(path.join(os.tmpdir(), prefix))
}

function testSafeStorage({ available = true } = {}) {
  const key = randomBytes(32)
  return {
    isEncryptionAvailable: () => available,
    getSelectedStorageBackend: () => 'keychain',
    encryptString(plaintext) {
      if (!available) throw new Error('keychain locked')
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, iv)
      const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
      return Buffer.concat([iv, cipher.getAuthTag(), ciphertext])
    },
    decryptString(payload) {
      if (!available) throw new Error('keychain locked')
      const buffer = Buffer.from(payload)
      const decipher = createDecipheriv('aes-256-gcm', key, buffer.subarray(0, 12))
      decipher.setAuthTag(buffer.subarray(12, 28))
      return Buffer.concat([decipher.update(buffer.subarray(28)), decipher.final()]).toString('utf8')
    },
  }
}

const identity = {
  gatewayUrl: 'https://relay.example.dev',
  email: 'alice@example.com',
  hostId: 'alice/mac-1',
  secret: 'very-secret-agent-token',
  accountTicketSecret: 'very-secret-ticket',
  deviceName: 'Alice Mac',
  deviceKey: 'device-key',
  authKind: 'account',
  updatedAt: 1,
}

test('identity vault encrypts device credentials and removes legacy plaintext', () => {
  const home = makeTmpDir()
  try {
    const stateDir = path.join(home, 'state')
    mkdirSync(stateDir, { recursive: true })
    const legacy = path.join(stateDir, 'gateway-identity.json')
    writeFileSync(legacy, JSON.stringify(identity), 'utf8')

    const vault = createIdentityVault({ homeDir: home, safeStorage: testSafeStorage(), platform: 'darwin' })
    assert.equal(vault.load().hostId, 'alice/mac-1')
    assert.equal(vault.status().legacyPlaintext, true)

    assert.equal(vault.importLegacy(), true)
    assert.equal(existsSync(legacy), false)
    assert.equal(vault.load().secret, identity.secret)
    assert.equal(vault.status().encrypted, true)
    assert.equal(vault.status().backend, 'macos-keychain')
    assert.equal(vault.status().legacyPlaintext, false)

    const vaultFile = readFileSync(path.join(stateDir, 'identity.vault.json'), 'utf8')
    assert.ok(!vaultFile.includes(identity.secret))
    assert.ok(!vaultFile.includes(identity.accountTicketSecret))
    const payload = JSON.parse(vaultFile)
    assert.equal(payload.scheme, 'electron-safe-storage-v1')
    assert.equal(payload.backend, 'macos-keychain')

    vault.clear()
    assert.equal(vault.load(), null)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('identity vault refuses to fall back to plaintext when secure storage is unavailable', () => {
  const home = makeTmpDir()
  try {
    const vault = createIdentityVault({
      homeDir: home,
      safeStorage: testSafeStorage({ available: false }),
      platform: 'darwin',
      logger: { warn() {} },
    })
    assert.throws(() => vault.save(identity), /钥匙串/)
    const stateDir = path.join(home, 'state')
    assert.equal(existsSync(path.join(stateDir, 'gateway-identity.json')), false)
    assert.equal(existsSync(path.join(stateDir, 'identity.vault.json')), false)
    assert.equal(vault.status().available, false)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('identity vault status does not touch the macOS keychain before credentials are used', () => {
  const home = makeTmpDir()
  try {
    let checks = 0
    const secureStorage = testSafeStorage()
    const original = secureStorage.isEncryptionAvailable
    secureStorage.isEncryptionAvailable = () => {
      checks += 1
      return original()
    }
    const vault = createIdentityVault({ homeDir: home, safeStorage: secureStorage, platform: 'darwin' })
    const status = vault.status()
    assert.equal(checks, 0)
    assert.equal(status.available, null)
    assert.equal(status.verified, false)
    assert.equal(status.backend, 'macos-keychain')
    assert.equal(status.encrypted, false)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('auth accepts an injected identity store without writing gateway-identity.json', () => {
  const home = makeTmpDir()
  let stored = null
  let clears = 0
  const store = {
    kind: 'test',
    load: () => stored,
    save: (value) => { stored = value },
    clear: () => { clears += 1; stored = null },
  }
  try {
    configureManualRelay({
      homeDir: home,
      gatewayUrl: 'https://relay.example.dev',
      hostId: 'alice/mac-2',
      secret: 'secret-from-store',
      identityStore: store,
    })
    assert.equal(loadIdentity(home, store).hostId, 'alice/mac-2')
    assert.equal(loadIdentity(home), null)
    assert.equal(existsSync(path.join(home, 'state', 'gateway-identity.json')), false)
    assert.equal(stored.secret, 'secret-from-store')
    clearIdentity(home, store)
    assert.equal(clears, 1)
    assert.equal(loadIdentity(home, store), null)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('desktop home migration copies data but never copies plaintext identity into the new directory', () => {
  const root = makeTmpDir()
  try {
    const legacyHome = path.join(root, 'legacy')
    const appDataDir = path.join(root, 'appdata')
    mkdirSync(path.join(legacyHome, 'state'), { recursive: true })
    mkdirSync(path.join(legacyHome, 'logs'), { recursive: true })
    writeFileSync(path.join(legacyHome, 'config.json'), JSON.stringify({ version: 1 }))
    writeFileSync(path.join(legacyHome, 'state', 'keys.json'), '{"keys":[]}')
    writeFileSync(path.join(legacyHome, 'state', 'gateway-identity.json'), JSON.stringify(identity))

    const prepared = prepareDesktopHome({ appDataDir, legacyHome, logger: { warn() {} } })
    assert.equal(prepared.migration, 'copied')
    assert.equal(prepared.homeDir, path.join(appDataDir, 'acdRemote', 'relay'))
    assert.ok(existsSync(path.join(prepared.homeDir, 'config.json')))
    assert.ok(existsSync(path.join(prepared.homeDir, 'state', 'keys.json')))
    assert.equal(existsSync(path.join(prepared.homeDir, 'state', 'gateway-identity.json')), false)
    assert.equal(prepared.importIdentityFrom, path.join(legacyHome, 'state', 'gateway-identity.json'))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('desktop home migration is not repeated after the target has data', () => {
  const root = makeTmpDir()
  try {
    const legacyHome = path.join(root, 'legacy')
    const appDataDir = path.join(root, 'appdata')
    const targetHome = path.join(appDataDir, 'acdRemote', 'relay')
    mkdirSync(path.join(legacyHome, 'state'), { recursive: true })
    mkdirSync(targetHome, { recursive: true })
    writeFileSync(path.join(legacyHome, 'config.json'), '{"version":1}')
    writeFileSync(path.join(targetHome, 'config.json'), '{"version":1}')
    writeFileSync(path.join(legacyHome, 'state', 'gateway-identity.json'), JSON.stringify(identity))

    const prepared = prepareDesktopHome({ appDataDir, legacyHome, logger: { warn() {} } })
    assert.equal(prepared.migration, 'none')
    assert.equal(prepared.importIdentityFrom, '')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('window state ignores off-screen positions and clamps too-small sizes', () => {
  const saved = windowStateFrom({ window: { width: 600, height: 700, x: 5000, y: 5000 } })
  assert.equal(saved.width, 1080)
  assert.equal(saved.height, 700)
  const normalized = normalizeWindowPosition(saved, [{ x: 0, y: 0, width: 1440, height: 900 }])
  assert.deepEqual(normalized, { x: undefined, y: undefined })
  const visible = normalizeWindowPosition({ x: 100, y: 120, width: 1080, height: 760 }, [{ x: 0, y: 0, width: 1440, height: 900 }])
  assert.deepEqual(visible, { x: 100, y: 120 })
})
