#!/usr/bin/env node
/**
 * acdRemote 桌面主入口：
 *   同时拉起「统一聚合中继引擎 (DSH + Antigravity + Codex)」与「本地桌面控制台 (127.0.0.1)」。
 *   若传入 --open，则自动用系统浏览器 / Chrome App 模式弹出登录与中继管理窗口。
 */
import os from 'node:os'
import { spawn } from 'node:child_process'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AcdRemoteRuntime } from './src/runtime.mjs'
import { isUsableIdentity } from './src/auth.mjs'
import { createConsoleServer } from './src/console-server.mjs'

function openDesktopWindow(url) {
  try {
    if (process.platform === 'darwin') {
      spawn('open', [url], { stdio: 'ignore', detached: true }).unref()
    } else if (process.platform === 'win32') {
      spawn('cmd', ['/c', 'start', '', url], { stdio: 'ignore', detached: true, windowsHide: true }).unref()
    } else {
      spawn('xdg-open', [url], { stdio: 'ignore', detached: true }).unref()
    }
  } catch {}
}

export async function launchAcdRemote({
  homeDir = process.env.ACD_REMOTE_HOME || join(os.homedir(), '.acd-remote'),
  consolePort = Number(process.env.ACD_CONSOLE_PORT || 44697),
  localPort = process.env.ACD_LOCAL_PORT ? Number(process.env.ACD_LOCAL_PORT) : null,
  lanPort = process.env.ACD_LAN_PORT ? Number(process.env.ACD_LAN_PORT) : null,
  autoStart = true,
  openBrowser = false,
  logger = console,
  identityStore = null,
  openExternal = null,
  virtualScreenRoot = null,
  hostScreenRoot = null,
} = {}) {
  const runtime = new AcdRemoteRuntime({ homeDir, localPort, lanPort, logger, identityStore, openExternal: openExternal || openDesktopWindow, virtualScreenRoot, hostScreenRoot })
  const consoleServer = createConsoleServer({ runtime, port: consolePort, logger })

  let bound
  try {
    bound = await consoleServer.listen(consolePort)
  } catch (err) {
    if (err?.code === 'EADDRINUSE') {
      bound = await consoleServer.listen(0)
    } else {
      throw err
    }
  }

  // 已登录账号（含仅持有会话尚未分配 Agent remote 的状态）时，自动拉起运行时
  if (autoStart && runtime.settings.autoStartRelay && isUsableIdentity(runtime.identity)) {
    await runtime.start().catch((err) => {
      logger.warn?.(`[acdRemote] 自动启动中继失败（可在界面手动重试）: ${String(err?.message || err)}`)
    })
  }

  if (openBrowser) {
    openDesktopWindow(bound.url)
  }

  return {
    runtime,
    consoleServer,
    consoleUrl: bound.url,
    consoleBareUrl: bound.bareUrl,
    consolePort: bound.port,
    async shutdown() {
      await runtime.stop()
      await consoleServer.close()
    },
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isMain) {
  const openBrowser = process.argv.includes('--open')
  const portArgIdx = process.argv.indexOf('--console-port')
  const consolePort = portArgIdx >= 0 ? Number(process.argv[portArgIdx + 1]) || 44697 : Number(process.env.ACD_CONSOLE_PORT || 44697)

  launchAcdRemote({ consolePort, openBrowser })
    .then((app) => {
      console.log(`[acdRemote] 桌面控制台已就绪: ${app.consoleBareUrl}`)
      console.log(`[acdRemote] 数据目录: ${app.runtime.homeDir}`)
      const stop = async () => {
        await app.shutdown()
        process.exit(0)
      }
      process.on('SIGINT', () => { void stop() })
      process.on('SIGTERM', () => { void stop() })
    })
    .catch((err) => {
      console.error(`[acdRemote] 启动失败: ${String(err?.message || err)}`)
      process.exit(1)
    })
}
