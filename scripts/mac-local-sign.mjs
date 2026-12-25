#!/usr/bin/env node
/**
 * 给本地测试构建做 ad-hoc 签名，让 Apple Silicon 上的 .app 可以启动。
 * 这不是发布签名：不会通过 Gatekeeper 分发校验，也不能替代 Developer ID + 公证。
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import path from 'node:path'

const dist = path.resolve('dist')
const app = readdirSync(dist)
  .filter((name) => name.startsWith('mac-'))
  .map((name) => path.join(dist, name, 'acdRemote.app'))
  .find((candidate) => existsSync(candidate))

if (!app) {
  console.error('未找到 dist/mac-*/acdRemote.app，请先运行 electron-builder。')
  process.exit(1)
}

execFileSync('codesign', ['--force', '--deep', '--sign', '-', app], { stdio: 'inherit' })
execFileSync('codesign', ['--verify', '--deep', '--strict', app], { stdio: 'inherit' })
console.log(`已对本地测试包执行 ad-hoc 签名：${path.relative(process.cwd(), app)}`)
console.log('注意：ad-hoc 签名仅用于本地运行，正式分发必须使用 Developer ID 签名并完成公证。')
