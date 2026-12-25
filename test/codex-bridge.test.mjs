import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'

import { candidateCodexBinaries, createAgentBridge, parseCodexProcessTable } from '../src/core/agent-bridge.mjs'

function makeTmpDir(prefix = 'acd-cdx-') {
  const base = process.platform !== 'win32' && existsSync('/tmp') ? '/tmp' : os.tmpdir()
  return mkdtempSync(path.join(base, prefix))
}

test('Codex discovery includes the new ChatGPT CodexCLI.app bundle path', () => {
  const macCandidates = candidateCodexBinaries('/Users/alice', 'darwin')
  assert.ok(macCandidates.includes('/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex'))
  assert.ok(macCandidates.includes('/Users/alice/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex'))
})

test('Codex connection starts a managed app-server daemon when the desktop has no shared socket', {
  skip: process.platform === 'win32',
  timeout: 20_000,
}, async () => {
  const root = makeTmpDir()
  const fakeCodex = path.join(root, 'codex')
  const script = `#!/usr/bin/env node
const crypto = require('node:crypto')
const fs = require('node:fs')
const net = require('node:net')
const path = require('node:path')
const { spawn } = require('node:child_process')

const codexHome = process.env.CODEX_HOME
const socketDir = path.join(codexHome, 'app-server-control')
const socketPath = path.join(socketDir, 'app-server-control.sock')
const args = process.argv.slice(2)

if (args.includes('--serve-test-daemon')) {
  fs.mkdirSync(socketDir, { recursive: true })
  try { fs.rmSync(socketPath, { force: true }) } catch {}
  const server = net.createServer((socket) => {
    let head = ''
    socket.on('data', (chunk) => {
      head += chunk.toString('latin1')
      const key = /^sec-websocket-key:\\s*(.+)$/im.exec(head)?.[1]?.trim()
      if (!key || !head.includes('\\r\\n\\r\\n')) return
      const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
      socket.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: ' + accept + '\\r\\n\\r\\n')
    })
    socket.on('error', () => {})
  })
  server.listen(socketPath)
  return
}

if (args[0] === 'app-server' && args[1] === 'proxy') {
  console.error('Error: failed to connect to socket at ' + socketPath + ': No such file or directory (os error 2)')
  process.exit(1)
}

if (args[0] === 'app-server' && args[1] === 'daemon' && args[2] === 'start') {
  const child = spawn(process.execPath, [__filename, '--serve-test-daemon'], {
    detached: true,
    stdio: 'ignore',
    env: process.env,
  })
  child.unref()
  fs.mkdirSync(socketDir, { recursive: true })
  fs.writeFileSync(socketPath + '.pid', String(child.pid))
  let attempts = 0
  const timer = setInterval(() => {
    attempts += 1
    if ((fs.existsSync(socketPath) && fs.statSync(socketPath).isSocket()) || attempts > 60) {
      clearInterval(timer)
      process.exit(attempts > 60 ? 1 : 0)
    }
  }, 50)
  return
}

console.error('unexpected args: ' + args.join(' '))
process.exit(2)
`
  writeFileSync(fakeCodex, script, 'utf8')
  chmodSync(fakeCodex, 0o755)
  const previousBin = process.env.QUAY_CODEX_BIN
  const previousCodexHome = process.env.CODEX_HOME
  process.env.QUAY_CODEX_BIN = fakeCodex
  process.env.CODEX_HOME = path.join(root, '.codex')
  const bridge = createAgentBridge({
    homeDir: root,
    dshAvailable: () => false,
    codexProcessDetectorOverride: async () => ({ desktopRunning: false, daemonRunning: false }),
    logger: { info() {}, warn() {}, error() {} },
  })
  try {
    const probe = await bridge.probeCodexStatus()
    assert.equal(probe.available, true)
    assert.equal(probe.running, false)
    assert.equal(probe.installed, true)
    assert.equal(probe.transportMode, 'CODEX_APP_SERVER')
    assert.equal(probe.daemonReused, false)

    const connection = await bridge.connectCodexUpstream()
    assert.equal(connection.kind, 'ws_socket')
    assert.equal(connection.daemonReused, true)
    connection.socket.destroy()
  } finally {
    bridge.close()
    if (previousBin === undefined) delete process.env.QUAY_CODEX_BIN
    else process.env.QUAY_CODEX_BIN = previousBin
    if (previousCodexHome === undefined) delete process.env.CODEX_HOME
    else process.env.CODEX_HOME = previousCodexHome
    const pidFile = path.join(root, '.codex', 'app-server-control', 'app-server-control.sock.pid')
    try {
      const pid = Number(readFileSync(pidFile, 'utf8'))
      if (pid > 0) process.kill(pid, 'SIGTERM')
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100))
    rmSync(root, { recursive: true, force: true })
  }
})

test('parseCodexProcessTable detects desktop and app-server while ignoring Chrome extension host and helpers', () => {
  const macPs = [
    '75307 /Users/alice/.codex/plugins/cache/openai-bundled/chrome/latest/extension-host/macos/arm64/ChatGPT for Chrome chrome-extension://abc/',
    '81001 /Applications/ChatGPT.app/Contents/Frameworks/ChatGPT Helper (Renderer).app/Contents/MacOS/ChatGPT Helper (Renderer) --type=renderer',
    '81002 /Applications/ChatGPT.app/Contents/MacOS/ChatGPT',
    '81003 /Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server --listen stdio://',
  ].join('\n')
  assert.deepEqual(parseCodexProcessTable(macPs, 'darwin'), {
    desktopRunning: true,
    daemonRunning: true,
  })

  const chromeOnlyPs = [
    '75307 /Users/alice/.codex/plugins/cache/openai-bundled/chrome/latest/extension-host/macos/arm64/ChatGPT for Chrome chrome-extension://abc/',
    '81004 /Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server proxy',
    '81005 /Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex app-server daemon version',
  ].join('\n')
  assert.deepEqual(parseCodexProcessTable(chromeOnlyPs, 'darwin'), {
    desktopRunning: false,
    daemonRunning: false,
  })

  const winTasklist = [
    '"Code.exe","1234","Console","1","100,000 K"',
    '"Codex.exe","5678","Console","1","200,000 K"',
  ].join('\r\n')
  assert.deepEqual(parseCodexProcessTable(winTasklist, 'win32'), {
    desktopRunning: true,
    daemonRunning: false,
  })
})

test('probeCodexStatus distinguishes offline, desktop SingletonLock online, and live control socket', {
  skip: process.platform === 'win32',
}, async () => {
  const root = makeTmpDir('acd-codex-probe-')
  const fakeCodex = path.join(root, 'codex')
  writeFileSync(fakeCodex, '#!/bin/sh\nexit 0\n', 'utf8')
  chmodSync(fakeCodex, 0o755)

  const userDataDir = path.join(root, 'Library', 'Application Support', 'Codex')
  mkdirSync(userDataDir, { recursive: true })
  const lockPath = path.join(userDataDir, 'SingletonLock')
  // 指向不可能存活的 PID，验证不会误报在线
  symlinkSync('test-host-99999999', lockPath)

  const previousBin = process.env.QUAY_CODEX_BIN
  const previousCodexHome = process.env.CODEX_HOME
  process.env.QUAY_CODEX_BIN = fakeCodex
  process.env.CODEX_HOME = path.join(root, '.codex')

  const bridge = createAgentBridge({
    homeDir: root,
    platform: 'darwin',
    dshAvailable: () => false,
    codexProcessDetectorOverride: async () => ({ desktopRunning: false, daemonRunning: false }),
    logger: { info() {}, warn() {}, error() {} },
  })

  let sockServer = null
  try {
    const offline = await bridge.probeCodexStatus()
    assert.equal(offline.available, true)
    assert.equal(offline.installed, true)
    assert.equal(offline.running, false)
    assert.equal(offline.desktopRunning, false)
    assert.equal(offline.daemonRunning, false)
    assert.equal(offline.daemonReused, false)

    // 更新 SingletonLock 指向当前存活进程 PID，应探测为桌面版在线
    rmSync(lockPath, { force: true })
    symlinkSync(`test-host-${process.pid}`, lockPath)
    const desktopOnline = await bridge.probeCodexStatus()
    assert.equal(desktopOnline.running, true)
    assert.equal(desktopOnline.desktopRunning, true)
    assert.equal(desktopOnline.daemonReused, false)
    assert.equal(desktopOnline.transportMode, 'CODEX_APP_SERVER')

    // 启动真实监听中的控制 socket，应探测为共享守护进程在线并可复用
    const controlDir = path.join(root, '.codex', 'app-server-control')
    mkdirSync(controlDir, { recursive: true })
    const sockPath = path.join(controlDir, 'app-server-control.sock')
    sockServer = net.createServer((s) => s.destroy())
    await new Promise((resolve) => sockServer.listen(sockPath, resolve))

    const socketOnline = await bridge.probeCodexStatus()
    assert.equal(socketOnline.running, true)
    assert.equal(socketOnline.daemonRunning, true)
    assert.equal(socketOnline.daemonReused, true)
    assert.equal(socketOnline.transportMode, 'DESKTOP_SHARED_PROXY')
    assert.equal(socketOnline.socketPath, sockPath)
  } finally {
    if (sockServer) await new Promise((resolve) => sockServer.close(resolve))
    bridge.close()
    if (previousBin === undefined) delete process.env.QUAY_CODEX_BIN
    else process.env.QUAY_CODEX_BIN = previousBin
    if (previousCodexHome === undefined) delete process.env.CODEX_HOME
    else process.env.CODEX_HOME = previousCodexHome
    rmSync(root, { recursive: true, force: true })
  }
})
