/**
 * dsh-remote 的「第三层保活」：relay 主进程自身的守护与开机自启。
 *
 * Linux 走 systemd --user（见 host.js 的 #ensureSystemdService），本文件补齐另外两个平台：
 *   - macOS:   ~/Library/LaunchAgents/<label>.plist  KeepAlive=true + RunAtLoad=true
 *   - Windows: 登录时启动的 SchTasks 任务，任务体是一个常驻 watchdog 循环，
 *              relay 进程消失就重新拉起（等价于 systemd 的 Restart=always）。
 *
 * 三个实现共享同一接口：ensure() / start() / stop() / isInstalled()。
 * ensure() 幂等：定义没变就不动已加载的服务，变了才 bootout + bootstrap 刷新。
 *
 * 只写这里，不碰 host.js 现有的 systemd 分支，避免 Linux 回归。
 */
import { execFile } from 'node:child_process'
import { existsSync } from 'node:fs'
import { chmod, mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
const HERE = dirname(fileURLToPath(import.meta.url))
export const WATCHDOG_PATH = join(HERE, 'watchdog.mjs')

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

async function atomicWriteFile(filePath, content, { mode = 0o600 } = {}) {
  await mkdir(dirname(filePath), { recursive: true })
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`
  await writeFile(tmp, content, { encoding: 'utf8', mode })
  if (process.platform !== 'win32') await chmod(tmp, mode).catch(() => {})
  try {
    await rename(tmp, filePath)
  } catch (error) {
    await rm(tmp, { force: true }).catch(() => {})
    throw error
  }
}

function xmlEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
}

function winQuote(value) {
  return `"${String(value ?? '').replace(/"/g, '\\"')}"`
}

/** launchd 的 PATH 很精简；把解析到的 node 目录与常见 Homebrew 路径并进去，确保 cloudflared 可被找到。 */
function macPath(runtime) {
  const parts = [
    dirname(runtime.command),
    '/opt/homebrew/bin',
    '/usr/local/bin',
    '/usr/bin',
    '/bin',
    process.env.PATH,
  ].filter(Boolean)
  return [...new Set(parts)].join(':')
}

class BaseService {
  constructor({ home, bin, configPath, logger, resolveRuntime, label }) {
    this.home = home
    this.bin = bin
    this.configPath = configPath
    this.logger = logger
    this.#_resolve = resolveRuntime
    this.label = label
  }

  #_resolve = null

  async resolve() {
    if (!this.bin || !existsSync(this.bin)) return null
    const runtime = await this.#_resolve()
    if (!runtime || runtime.runnable === false) return null
    return runtime
  }

  logDir() {
    return join(this.home, 'logs')
  }

  relayLog() {
    return join(this.logDir(), 'relay.log')
  }

  workDir() {
    return this.home
  }

  warn(message, error) {
    this.logger?.warn?.(`botmode: ${message}: ${String(error?.message ?? error)}`)
  }
}

/** macOS：launchd LaunchAgent，KeepAlive + RunAtLoad。 */
export class LaunchdService extends BaseService {
  constructor(options) {
    super({ ...options, label: options.label || 'com.deepseek-ai.dsh-remote' })
  }

  get kind() {
    return 'launchd'
  }

  plistPath() {
    return join(homedir(), 'Library', 'LaunchAgents', `${this.label}.plist`)
  }

  uid() {
    return typeof process.getuid === 'function' ? process.getuid() : 501
  }

  target() {
    return `gui/${this.uid()}/${this.label}`
  }

  plistBody(runtime) {
    const args = [
      runtime.command,
      this.bin,
      'up',
      '--foreground',
      '--config',
      this.configPath,
    ]
    const argv = args.map((item) => `    <string>${xmlEscape(item)}</string>`).join('\n')
    const env = [
      ['HOME', homedir()],
      ['NODE_ENV', 'production'],
      ['DSH_REMOTE_HOME', this.home],
      ['PATH', macPath(runtime)],
      ...(runtime.extraEnv?.ELECTRON_RUN_AS_NODE ? [['ELECTRON_RUN_AS_NODE', '1']] : []),
    ]
    const envBlock = env
      .map(([key, value]) => `    <key>${xmlEscape(key)}</key>\n    <string>${xmlEscape(value)}</string>`)
      .join('\n')
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
      '<plist version="1.0">',
      '<dict>',
      '  <key>Label</key>',
      `  <string>${xmlEscape(this.label)}</string>`,
      '  <key>ProgramArguments</key>',
      '  <array>',
      argv,
      '  </array>',
      '  <key>KeepAlive</key>',
      '  <true/>',
      '  <key>RunAtLoad</key>',
      '  <true/>',
      '  <key>WorkingDirectory</key>',
      `  <string>${xmlEscape(this.workDir())}</string>`,
      '  <key>EnvironmentVariables</key>',
      '  <dict>',
      envBlock,
      '  </dict>',
      '  <key>StandardOutPath</key>',
      `  <string>${xmlEscape(this.relayLog())}</string>`,
      '  <key>StandardErrorPath</key>',
      `  <string>${xmlEscape(this.relayLog())}</string>`,
      '</dict>',
      '</plist>',
      '',
    ].join('\n')
  }

  async isLoaded() {
    try {
      await execFileAsync('launchctl', ['print', this.target()], { timeout: 4_000, windowsHide: true })
      return true
    } catch {
      return false
    }
  }

  async isInstalled() {
    return existsSync(this.plistPath())
  }

  async ensure() {
    const runtime = await this.resolve()
    if (!runtime) return false
    const plistPath = this.plistPath()
    const body = this.plistBody(runtime)
    await mkdir(this.logDir(), { recursive: true })
    let existing = ''
    try {
      existing = await readFile(plistPath, 'utf8')
    } catch {}
    const changed = existing !== body
    if (changed) await atomicWriteFile(plistPath, body, { mode: 0o644 })

    const loaded = await this.isLoaded()
    if (!loaded || changed) {
      if (loaded) await execFileAsync('launchctl', ['bootout', this.target()], { timeout: 8_000, windowsHide: true }).catch(() => {})
      const boot = await execFileAsync('launchctl', ['bootstrap', `gui/${this.uid()}`, plistPath], {
        timeout: 12_000,
        windowsHide: true,
      }).catch((error) => error)
      if (boot instanceof Error) {
        // bootstrap 在「已加载」时会报错，只要服务确实在就接受
        if (!(await this.isLoaded())) {
          this.warn('launchd bootstrap failed', boot)
          return false
        }
      }
      await execFileAsync('launchctl', ['enable', this.target()], { timeout: 8_000, windowsHide: true }).catch(() => {})
    }
    return true
  }

  async start() {
    const kick = await execFileAsync('launchctl', ['kickstart', this.target()], {
      timeout: 10_000,
      windowsHide: true,
    }).catch((error) => error)
    if (kick instanceof Error) {
      await execFileAsync('launchctl', ['start', this.label], { timeout: 10_000, windowsHide: true }).catch(() => {})
    }
  }

  async stop() {
    await execFileAsync('launchctl', ['bootout', this.target()], { timeout: 10_000, windowsHide: true }).catch(() => {})
  }
}

/** Windows：登录计划任务 + 常驻 watchdog。任务本身在系统层保活，watchdog 在进程层保活。 */
export class SchTasksService extends BaseService {
  constructor(options) {
    super({ ...options, label: options.label || 'DSH Remote Watchdog' })
  }

  get kind() {
    return 'schtasks'
  }

  async isInstalled() {
    try {
      await execFileAsync('schtasks', ['/Query', '/TN', this.label, '/FO', 'LIST'], {
        timeout: 8_000,
        windowsHide: true,
      })
      return true
    } catch {
      return false
    }
  }

  taskCommand(runtime) {
    const args = [
      runtime.command,
      WATCHDOG_PATH,
      this.bin,
      this.configPath,
      this.home,
    ]
    return args.map(winQuote).join(' ')
  }

  async ensure() {
    const runtime = await this.resolve()
    if (!runtime) return false
    await mkdir(this.logDir(), { recursive: true })
    if (await this.isInstalled()) return true
    const tr = this.taskCommand(runtime)
    const common = ['/Create', '/SC', 'ONLOGON', '/TN', this.label, '/TR', tr, '/F']
    // /RL HIGHEST 在非管理员下会失败，退化到普通权限重试一次
    let created = await execFileAsync('schtasks', [...common, '/RL', 'HIGHEST'], {
      timeout: 15_000,
      windowsHide: true,
    }).then(() => true).catch((error) => error)
    if (created instanceof Error) {
      created = await execFileAsync('schtasks', common, { timeout: 15_000, windowsHide: true })
        .then(() => true)
        .catch((error) => error)
    }
    if (created instanceof Error) {
      this.warn('schtasks create failed', created)
      return false
    }
    return true
  }

  async start() {
    await execFileAsync('schtasks', ['/Run', '/TN', this.label], { timeout: 12_000, windowsHide: true }).catch(() => {})
  }

  async stop() {
    await execFileAsync('schtasks', ['/End', '/TN', this.label], { timeout: 12_000, windowsHide: true }).catch(() => {})
  }
}

/** 按平台选择服务实现；不支持或未授权时返回 null，host.js 会走原来的 detached/in-process 兜底。 */
export function createServiceManager({ platform = process.platform, ...options } = {}) {
  if (platform === 'darwin') return new LaunchdService(options)
  if (platform === 'win32') return new SchTasksService(options)
  return null
}

export { sleep }
