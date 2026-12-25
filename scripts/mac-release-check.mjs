#!/usr/bin/env node
/**
 * macOS 发布前检查：签名身份与公证凭据是否就绪。
 *
 * 用法：
 *   npm run mac:release:check
 *   npm run mac:release:check -- --strict   # 发布门禁，缺少任一凭据即失败
 */
import { execFileSync } from 'node:child_process'

const strict = process.argv.includes('--strict')
const env = process.env

const hasApiKey = Boolean(env.APPLE_API_KEY && env.APPLE_API_KEY_ID && env.APPLE_API_ISSUER)
const hasAppleId = Boolean(env.APPLE_ID && env.APPLE_APP_SPECIFIC_PASSWORD && env.APPLE_TEAM_ID)
const hasKeychainProfile = Boolean(env.APPLE_KEYCHAIN && env.APPLE_KEYCHAIN_PROFILE)
const notarizationReady = hasApiKey || hasAppleId || hasKeychainProfile

let localSigningIdentity = ''
try {
  localSigningIdentity = execFileSync('security', ['find-identity', '-v', '-p', 'codesigning'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  })
} catch {}
const hasDeveloperId = /Developer ID Application/.test(localSigningIdentity)
const hasSigningSource = Boolean(env.CSC_LINK || env.CSC_NAME) || hasDeveloperId
const signingDisabled = env.CSC_IDENTITY_AUTO_DISCOVERY === 'false'

const rows = [
  ['签名证书', hasSigningSource && !signingDisabled, hasSigningSource
    ? signingDisabled ? '检测到证书，但 CSC_IDENTITY_AUTO_DISCOVERY=false 禁用了自动发现' : '已找到 Developer ID / CSC 凭据'
    : '未找到 Developer ID Application，也未设置 CSC_LINK / CSC_NAME'],
  ['公证凭据', notarizationReady, hasApiKey
    ? '使用 App Store Connect API Key'
    : hasAppleId
      ? '使用 Apple ID + App 专用密码'
      : hasKeychainProfile
        ? '使用 notarytool Keychain Profile'
        : '未设置 APPLE_API_KEY 三件套、Apple ID 三件套或 Keychain Profile'],
]

for (const [name, ok, detail] of rows) {
  console.log(`${ok ? '✓' : '✗'} ${name}：${detail}`)
}
if (!hasDeveloperId) {
  console.log('\n提示：本机没有 Developer ID 证书时，仍可用以下命令产出本地测试包：')
  console.log('  CSC_IDENTITY_AUTO_DISCOVERY=false npm run desktop:build:mac:dir')
  console.log('该测试包不会通过 Gatekeeper 发布校验，不代表正式发布产物。')
}
if (!notarizationReady) {
  console.log('公证凭据缺失时 electron-builder 会跳过公证；正式发布前请按 README 配置。')
}

if (strict && (!hasSigningSource || signingDisabled || !notarizationReady)) {
  console.error('\nmacOS 发布检查未通过：请先补齐签名与公证凭据。')
  process.exit(1)
}
