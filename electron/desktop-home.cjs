'use strict'

/**
 * 桌面端数据目录与旧版本迁移。
 *
 * 旧版 Electron 与 CLI 都使用 ~/.acd-remote。macOS 客户端迁移到
 * ~/Library/Application Support/acdRemote/relay，并在复制时跳过明文身份文件；
 * 身份文件由 main.cjs 通过钥匙串保险库单独导入，避免明文进入新目录。
 */
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const LEGACY_IDENTITY_REL = path.join('state', 'gateway-identity.json')

function copyLegacyData(legacyHome, targetHome) {
  fs.mkdirSync(targetHome, { recursive: true })
  fs.cpSync(legacyHome, targetHome, {
    recursive: true,
    errorOnExist: false,
    force: false,
    filter(source) {
      const relative = path.relative(legacyHome, source)
      return relative !== LEGACY_IDENTITY_REL
        && relative !== path.join('state', 'identity.vault.json')
        && path.basename(source) !== '.DS_Store'
    },
  })
}

function directoryHasData(dir) {
  try {
    return fs.existsSync(path.join(dir, 'config.json')) || fs.existsSync(path.join(dir, 'state'))
  } catch {
    return false
  }
}

function prepareDesktopHome({
  appDataDir,
  legacyHome = path.join(os.homedir(), '.acd-remote'),
  logger = console,
} = {}) {
  if (!appDataDir) throw new Error('prepareDesktopHome requires appDataDir')
  const targetHome = path.join(appDataDir, 'acdRemote', 'relay')
  const legacyIdentity = path.join(legacyHome, LEGACY_IDENTITY_REL)
  let migration = 'none'
  let homeDir = targetHome
  let importIdentityFrom = ''

  if (!directoryHasData(targetHome)) {
    if (fs.existsSync(legacyHome) && directoryHasData(legacyHome)) {
      try {
        copyLegacyData(legacyHome, targetHome)
        migration = 'copied'
        if (fs.existsSync(legacyIdentity)) importIdentityFrom = legacyIdentity
      } catch (error) {
        logger?.warn?.(`[acdRemote:home] 迁移旧数据目录失败，继续使用旧目录: ${String(error?.message || error)}`)
        homeDir = legacyHome
        migration = 'fallback-legacy'
        if (fs.existsSync(legacyIdentity)) importIdentityFrom = legacyIdentity
      }
    }
  }

  fs.mkdirSync(homeDir, { recursive: true })
  return { homeDir, targetHome, legacyHome, migration, importIdentityFrom }
}

module.exports = {
  LEGACY_IDENTITY_REL,
  copyLegacyData,
  directoryHasData,
  prepareDesktopHome,
}
