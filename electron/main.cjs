'use strict'

/**
 * acdRemote Electron 桌面壳（支持 Windows / macOS / Linux 安装包与系统托盘常驻）。
 *
 * 复用 acd-remote.mjs 的统一运行时与 127.0.0.1 控制台，不重复实现任何协议逻辑。
 */
const { app, BrowserWindow, Menu, Tray, nativeImage, shell } = require('electron')
const path = require('node:path')
const { pathToFileURL } = require('node:url')

let mainWindow = null
let tray = null
let runtimeApp = null
let isQuitting = false

const singleLock = app.requestSingleInstanceLock()
if (!singleLock) {
  app.quit()
}

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore()
    mainWindow.show()
    mainWindow.focus()
  }
})

function buildTrayIcon() {
  const svg = [
    '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 28 28">',
    '<rect width="28" height="28" rx="6" fill="#141A24"/>',
    '<rect x="5" y="5" width="7" height="7" rx="1.8" fill="#FFFFFF"/>',
    '<rect x="16" y="5" width="7" height="7" rx="1.8" fill="#94A3B8"/>',
    '<rect x="5" y="16" width="7" height="7" rx="1.8" fill="#94A3B8"/>',
    '<rect x="16" y="16" width="7" height="7" rx="1.8" fill="#0F62FE"/>',
    '</svg>',
  ].join('')
  return nativeImage.createFromDataURL(`data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`)
}

async function boot() {
  const entryUrl = pathToFileURL(path.join(__dirname, '..', 'acd-remote.mjs')).href
  const { launchAcdRemote } = await import(entryUrl)
  runtimeApp = await launchAcdRemote({ autoStart: true, openBrowser: false })

  mainWindow = new BrowserWindow({
    width: 1080,
    height: 760,
    minWidth: 780,
    minHeight: 560,
    title: 'acdRemote',
    backgroundColor: '#F3F5F8',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  })

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    void shell.openExternal(url)
    return { action: 'deny' }
  })

  await mainWindow.loadURL(runtimeApp.consoleUrl)

  mainWindow.on('close', (e) => {
    if (!isQuitting) {
      e.preventDefault()
      mainWindow.hide()
    }
  })

  tray = new Tray(buildTrayIcon())
  tray.setToolTip('acdRemote — DSH / Antigravity / Codex 聚合中继')
  tray.setContextMenu(Menu.buildFromTemplate([
    {
      label: '打开控制台',
      click: () => {
        if (mainWindow) {
          mainWindow.show()
          mainWindow.focus()
        }
      },
    },
    {
      label: '启动中继',
      click: () => { void runtimeApp?.runtime?.start() },
    },
    {
      label: '停止中继',
      click: () => { void runtimeApp?.runtime?.stop() },
    },
    { type: 'separator' },
    {
      label: '退出 acdRemote',
      click: () => {
        isQuitting = true
        app.quit()
      },
    },
  ]))
  tray.on('double-click', () => {
    if (mainWindow) {
      mainWindow.show()
      mainWindow.focus()
    }
  })
}

app.whenReady().then(boot).catch((err) => {
  console.error('[acdRemote:electron] boot failed:', err)
  app.quit()
})

app.on('before-quit', async (e) => {
  if (runtimeApp) {
    e.preventDefault()
    const target = runtimeApp
    runtimeApp = null
    try { await target.shutdown() } catch {}
    app.exit(0)
  }
})
