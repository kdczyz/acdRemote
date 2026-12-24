#!/usr/bin/env node
/**
 * dsh-remote Windows watchdog（由 SchTasks 登录任务常驻拉起）。
 *
 * 职责只有一个：盯住 relay 主进程，发现它死了/不健康就重新 up()。
 * 等价于 systemd 的 Restart=always + RestartSec。
 *
 * 用法：node watchdog.mjs <dsh-remote.mjs> <config.json> <home> [--interval 15] [--once]
 *   --once 用于自检：只跑一轮检查就退出。
 */
import { spawn } from 'node:child_process'
import { existsSync } from 'node:fs'
import { readFile, appendFile, mkdir } from 'node:fs/promises'
import { dirname, join } from 'node:path'

const [, , rawBin, rawConfig, rawHome, ...flags] = process.argv
const bin = rawBin && rawBin !== '--once' ? rawBin.replace(/^"|"$/g, '') : null
const configPath = rawConfig && rawConfig !== '--once' ? rawConfig.replace(/^"|"$/g, '') : null
const home = rawHome && rawHome !== '--once' ? rawHome.replace(/^"|"$/g, '') : null
const once = flags.includes('--once')
const intervalIdx = flags.indexOf('--interval')
const intervalMs = (intervalIdx >= 0 && Number(flags[intervalIdx + 1]) > 0
  ? Number(flags[intervalIdx + 1])
  : 15) * 1000

const stateDir = join(home || process.cwd(), 'state')
const runtimePath = join(stateDir, 'runtime.json')
const logPath = join(home || process.cwd(), 'logs', 'watchdog.log')

let stopped = false
process.once('SIGTERM', () => { stopped = true })
process.once('SIGINT', () => { stopped = true })

async function log(message) {
  const line = `${new Date().toISOString()} ${message}\n`
  try {
    await mkdir(dirname(logPath), { recursive: true })
    await appendFile(logPath, line, 'utf8')
  } catch {}
}

async function readJson(path) {
  try {
    return JSON.parse(await readFile(path, 'utf8'))
  } catch {
    return null
  }
}

function alive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

async function healthy(port) {
  if (!Number.isInteger(port) || port <= 0) return false
  try {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 2500)
    try {
      const res = await fetch(`http://127.0.0.1:${port}/__dsh/health`, { signal: controller.signal })
      return res.status === 200
    } finally {
      clearTimeout(timer)
    }
  } catch {
    return false
  }
}

async function bringUp() {
  if (!bin || !existsSync(bin)) {
    await log(`skip: relay script not found (${bin ?? 'unset'})`)
    return false
  }
  const args = [bin, 'up']
  if (configPath) args.push('--config', configPath)
  let child
  try {
    child = spawn(process.execPath, args, {
      cwd: home || process.cwd(),
      detached: true,
      windowsHide: true,
      stdio: 'ignore',
      env: { ...process.env, DSH_REMOTE_HOME: home || process.env.DSH_REMOTE_HOME || '' },
    })
    child.unref()
  } catch (error) {
    await log(`spawn failed: ${String(error?.message ?? error)}`)
    return false
  }
  await log(`relaunch requested pid=${child.pid}`)
  return true
}

async function tick() {
  const runtime = await readJson(runtimePath)
  const running = Boolean(runtime && alive(runtime.pid))
  const ok = running && await healthy(runtime.listen?.port)
  if (!ok) {
    const reason = !runtime ? 'no-runtime'
      : !running ? `relay-dead(pid=${runtime.pid})`
        : 'relay-unhealthy'
    await log(`down detected: ${reason}; bringing up`)
    await bringUp()
    return false
  }
  return true
}

async function main() {
  await log(`watchdog start bin=${bin ?? 'unset'} home=${home ?? 'unset'} interval=${intervalMs}ms${once ? ' once' : ''}`)
  if (!bin || !home) {
    await log('missing arguments; usage: watchdog.mjs <script> <config> <home>')
    process.exitCode = 2
    return
  }
  await tick()
  if (once) return
  while (!stopped) {
    await new Promise((resolve) => setTimeout(resolve, intervalMs))
    if (stopped) break
    await tick()
  }
  await log('watchdog stopped')
}

await main()
