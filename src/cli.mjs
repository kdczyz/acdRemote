#!/usr/bin/env node
/**
 * acdRemote 命令行入口（适合无头服务器、SSH 终端或自动化脚本）。
 */
import os from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { AcdRemoteRuntime } from './runtime.mjs'
import { DEFAULT_GATEWAY_URL, configureManualRelay, importSessionCookie, loginWithPassword } from './auth.mjs'

function parseArgs(argv) {
  const out = { _: [] }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a.startsWith('--')) {
      const eq = a.indexOf('=')
      if (eq > 0) {
        out[a.slice(2, eq)] = a.slice(eq + 1)
      } else {
        const key = a.slice(2)
        const next = argv[i + 1]
        if (next && !next.startsWith('--')) {
          out[key] = next
          i += 1
        } else {
          out[key] = true
        }
      }
    } else {
      out._.push(a)
    }
  }
  return out
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const cmd = (args.help || args._[0] === 'help' || args._.includes('-h')) ? 'help' : (args._[0] || 'up')
  const homeDir = String(args.home || process.env.ACD_REMOTE_HOME || join(os.homedir(), '.acd-remote'))

  if (cmd === 'login') {
    const id = await loginWithPassword({
      homeDir,
      gatewayUrl: args['gateway-url'] || DEFAULT_GATEWAY_URL,
      email: args.email,
      password: args.password,
      deviceName: args['device-name'] || os.hostname(),
    })
    console.log(`已登录并登记设备: ${id.hostId} (${id.gatewayUrl})`)
    return
  }

  if (cmd === 'import-cookie') {
    const id = await importSessionCookie({
      homeDir,
      gatewayUrl: args['gateway-url'] || DEFAULT_GATEWAY_URL,
      cookie: args.cookie,
      deviceName: args['device-name'] || os.hostname(),
    })
    console.log(`已通过 Cookie 登记设备: ${id.hostId} (${id.gatewayUrl})`)
    return
  }

  if (cmd === 'configure') {
    const id = configureManualRelay({
      homeDir,
      gatewayUrl: args['gateway-url'],
      hostId: args['host-id'],
      secret: args.secret,
      accountTicketSecret: args['ticket-secret'] || '',
      deviceName: args['device-name'] || os.hostname(),
    })
    console.log(`已写入自建中转配置: ${id.hostId} (${id.gatewayUrl})`)
    return
  }

  if (cmd === 'up') {
    const runtime = new AcdRemoteRuntime({
      homeDir,
      localPort: args['local-port'] ? Number(args['local-port']) : null,
      lanPort: args['lan-port'] ? Number(args['lan-port']) : null,
      logger: console,
    })
    const status = await runtime.start()
    console.log(`[acdRemote] 运行中 hostId=${status.account.hostId || '(未登录)'} local=127.0.0.1:${status.localPort} lanPort=${status.relay.lanPort}`)
    console.log(`[acdRemote] 能力: DSH=${status.agents.dsh.available} Antigravity=${status.agents.antigravity.available} Codex=${status.agents.codex.available}`)
    const stop = async () => {
      await runtime.stop()
      process.exit(0)
    }
    process.on('SIGINT', () => { void stop() })
    process.on('SIGTERM', () => { void stop() })
    return
  }

  if (cmd === 'status') {
    const runtime = new AcdRemoteRuntime({ homeDir })
    const diag = await runtime.runDiagnostics()
    console.log(JSON.stringify({ status: runtime.getStatus(), diagnostics: diag }, null, 2))
    return
  }

  console.log([
    'acdRemote CLI — DSH + Antigravity + Codex 三端聚合中继',
    '',
    '用法:',
    '  node acd-remote.mjs [--open] [--console-port 44697]          启动桌面控制台 + 聚合中继',
    '  node src/cli.mjs login --email <email> --password <pwd> [--device-name "My PC"]',
    '  node src/cli.mjs import-cookie --cookie "dsh_hub_user=..."',
    '  node src/cli.mjs configure --gateway-url <url> --host-id <id> --secret <secret>',
    '  node src/cli.mjs up [--home ~/.acd-remote] [--local-port 44698] [--lan-port 0]',
    '  node src/cli.mjs status',
  ].join('\n'))
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((err) => {
    console.error(`[acdRemote] ${String(err?.message || err)}`)
    process.exit(1)
  })
}
