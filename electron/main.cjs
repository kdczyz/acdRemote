'use strict'

/**
 * acdRemote macOS 桌面客户端外壳。
 *
 * 设计要点：
 *   - 中继运行时与窗口解耦：关闭窗口只隐藏，中继继续在菜单栏后台运行；
 *   - 设备凭据通过 Electron safeStorage 加密后落在保险库文件，密钥在系统钥匙串；
 *   - 首次升级自动迁移旧数据目录，并把旧的明文 gateway-identity.json 加密后删除；
 *   - 登录项只启动到后台，点击菜单栏图标或再次打开应用才显示窗口。
 */
const {
  app,
  BrowserWindow,
  Menu,
  Tray,
  Notification,
  nativeImage,
  shell,
  safeStorage,
  screen,
  session,
  ipcMain,
  dialog,
} = require('electron')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')
const { pathToFileURL } = require('node:url')

const { prepareDesktopHome } = require('./desktop-home.cjs')
const { createIdentityVault } = require('./vault.cjs')
const { readState, updateState, windowStateFrom, normalizeWindowPosition } = require('./desktop-state.cjs')

const APP_NAME = 'acdRemote'
const APP_ID = 'com.quaybot.acdremote'
const ALLOWED_CLIPBOARD_PERMISSIONS = new Set(['clipboard-sanitized-write'])

let mainWindow = null
let tray = null
let trayMenu = null
let runtimeApp = null
let identityVault = null
let desktopStateFile = ''
let desktopState = {}
let isQuitting = false
let shutdownStarted = false
let pendingNavigatePage = ''
let saveWindowTimer = null
let lastRelayState = ''
let lastTraySignature = ''
let lastNotificationAt = 0

app.setName(APP_NAME)
if (process.platform === 'win32') app.setAppUserModelId(APP_ID)

// 可选的数据根目录覆盖，便于在隔离目录运行自动化测试或便携场景。
// 必须在 requestSingleInstanceLock 与 Chromium 初始化缓存前设置。
if (process.env.ACD_REMOTE_APP_DATA) {
  const overrideRoot = path.resolve(process.env.ACD_REMOTE_APP_DATA)
  fs.mkdirSync(path.join(overrideRoot, APP_NAME), { recursive: true })
  app.setPath('appData', overrideRoot)
  app.setPath('userData', path.join(overrideRoot, APP_NAME, 'electron'))
}

const gotSingleInstanceLock = app.requestSingleInstanceLock()
if (!gotSingleInstanceLock) {
  app.quit()
} else {
  app.on('second-instance', () => { showMainWindow() })
}

function showMainWindow() {
  if (!mainWindow) return
  if (process.platform === 'darwin') app.dock?.show()
  if (mainWindow.isMinimized()) mainWindow.restore()
  mainWindow.show()
  mainWindow.focus()
}

function hideMainWindow() {
  if (!mainWindow) return
  mainWindow.hide()
  if (process.platform === 'darwin') app.dock?.hide()
}

function openMainWindowPage(page) {
  showMainWindow()
  if (!mainWindow) {
    pendingNavigatePage = page
    return
  }
  if (mainWindow.webContents.isLoading()) {
    pendingNavigatePage = page
  } else {
    mainWindow.webContents.send('desktop:navigate', page)
  }
}

function trayIcon() {
  if (process.platform === 'darwin') {
    const svg = [
      '<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 28 28">',
      '<rect x="4" y="4" width="8" height="8" rx="2" fill="#000"/>',
      '<rect x="16" y="4" width="8" height="8" rx="2" fill="#000" opacity="0.55"/>',
      '<rect x="4" y="16" width="8" height="8" rx="2" fill="#000" opacity="0.55"/>',
      '<rect x="16" y="16" width="8" height="8" rx="2" fill="#000"/>',
      '</svg>',
    ].join('')
    const image = nativeImage.createFromDataURL(`data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`)
    image.setTemplateImage(true)
    return image
  }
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

function ensureDesktopState() {
  if (!desktopStateFile) desktopStateFile = path.join(app.getPath('appData'), APP_NAME, 'desktop-state.json')
}

function loginItemEnabled() {
  if (!app.isPackaged) return false
  try {
    return Boolean(app.getLoginItemSettings().openAtLogin)
  } catch {
    return false
  }
}

function setLoginItem(enabled) {
  if (!app.isPackaged) return false
  const value = Boolean(enabled)
  try {
    const options = { openAtLogin: value }
    if (process.platform === 'win32') {
      options.path = process.execPath
      options.args = ['--hidden']
    }
    app.setLoginItemSettings(options)
    return loginItemEnabled()
  } catch (error) {
    console.warn('[acdRemote:electron] 设置登录项失败:', String(error?.message || error))
    return loginItemEnabled()
  }
}

function wasStartedAtLogin() {
  try {
    return Boolean(app.getLoginItemSettings().wasOpenedAtLogin)
  } catch {
    return false
  }
}

function relaySummary(status) {
  if (!status) return { key: 'starting', label: '正在初始化', detail: '中继尚未就绪' }
  if (status.starting) return { key: 'starting', label: '正在启动', detail: '正在拉起本机中继' }
  if (!status.running) {
    return {
      key: 'stopped',
      label: '已停止',
      detail: status.lastError ? `上次错误：${status.lastError}` : '本机中继当前未运行',
    }
  }
  if (!status.account?.loggedIn) {
    return { key: 'local', label: '纯局域网模式', detail: `127.0.0.1:${status.localPort || '--'}` }
  }
  if (status.relay?.mode === 'multi') {
    const remotes = status.relay?.remotes || {}
    const onlineLabels = Object.values(remotes)
      .filter((r) => r && r.active && r.lanes?.rt === 'connected')
      .map((r) => r.label || r.agentType)
    if (onlineLabels.length > 0) {
      return { key: 'online', label: `${onlineLabels.length} 个 Agent 在线`, detail: onlineLabels.join(' / ') }
    }
    if (status.relay.activeCount > 0) {
      return { key: 'connecting', label: '正在连接中继', detail: `${status.relay.activeCount} 个 Agent 隧道连接中` }
    }
    if (status.relay.lastError) {
      return { key: 'error', label: '节点分配异常', detail: status.relay.lastError }
    }
    return { key: 'online', label: '已登录，等待 Agent', detail: status.relay.assignedCount > 0 ? `已保留 ${status.relay.assignedCount} 个节点` : '检测到 Agent 上线后自动分配' }
  }
  const lane = status.relay?.lanes?.rt || 'stopped'
  if (lane === 'connected') {
    return { key: 'online', label: '中继在线', detail: status.account.hostId || status.relay?.activeGatewayUrl || '' }
  }
  if (lane === 'error' || lane === 'auth_failed') {
    return { key: 'error', label: '中继异常', detail: status.relay?.lastError || status.relay?.authError || '连接失败' }
  }
  return { key: 'connecting', label: '正在连接中继', detail: status.account.deviceName || status.hostname || '' }
}

function notify(title, body) {
  if (!Notification.isSupported()) return
  const now = Date.now()
  if (now - lastNotificationAt < 2500) return
  lastNotificationAt = now
  try {
    const item = new Notification({ title, body, silent: false })
    item.on('click', showMainWindow)
    item.show()
  } catch {}
}

function handleRelayTransition(status) {
  const summary = relaySummary(status)
  if (lastRelayState && summary.key !== lastRelayState) {
    if (summary.key === 'online') notify('acdRemote 已上线', '手机端现在可以通过该节点接入。')
    if (summary.key === 'error') notify('acdRemote 连接异常', summary.detail || '中继连接失败，将自动重试。')
    if (summary.key === 'stopped') notify('acdRemote 中继已停止', '可在菜单栏图标中重新启动。')
  }
  lastRelayState = summary.key
  const signature = `${summary.key}|${summary.label}|${summary.detail}`
  if (signature !== lastTraySignature) {
    lastTraySignature = signature
    rebuildTrayMenu()
  }
}

function rebuildTrayMenu() {
  if (!tray) return
  const status = runtimeApp?.runtime?.getStatus?.()
  const summary = relaySummary(status)
  const running = Boolean(status?.running)
  tray.setToolTip(`${APP_NAME} — ${summary.label}`)
  trayMenu = Menu.buildFromTemplate([
    { label: `${summary.label} · ${summary.detail || 'acdRemote'}`, enabled: false },
    { type: 'separator' },
    { label: '打开控制台', click: () => showMainWindow() },
    {
      label: running ? '停止中继' : '启动中继',
      enabled: Boolean(runtimeApp?.runtime) && !status?.starting,
      click: async () => {
        try {
          if (running) await runtimeApp.runtime.stop()
          else await runtimeApp.runtime.start()
        } catch (error) {
          notify('acdRemote 操作失败', String(error?.message || error))
        }
      },
    },
    { type: 'separator' },
    {
      label: '登录时自动启动',
      type: 'checkbox',
      enabled: app.isPackaged,
      checked: loginItemEnabled(),
      click: (item) => {
        setLoginItem(item.checked)
        rebuildTrayMenu()
        mainWindow?.webContents.send('desktop:state-changed')
      },
    },
    {
      label: '打开数据目录',
      click: () => { if (runtimeApp?.runtime?.homeDir) void shell.openPath(runtimeApp.runtime.homeDir) },
    },
    { type: 'separator' },
    {
      label: `退出 ${APP_NAME}`,
      click: () => {
        isQuitting = true
        app.quit()
      },
    },
  ])
  if (process.platform !== 'darwin') tray.setContextMenu(trayMenu)
}

function syncDockVisibility() {
  if (process.platform !== 'darwin' || !app.dock) return
  if (mainWindow?.isVisible()) app.dock.show()
  else app.dock.hide()
}

function saveWindowState() {
  if (!mainWindow || !desktopStateFile) return
  try {
    const bounds = mainWindow.getNormalBounds()
    desktopState = updateState(desktopStateFile, {
      window: {
        width: bounds.width,
        height: bounds.height,
        x: bounds.x,
        y: bounds.y,
        maximized: mainWindow.isMaximized(),
      },
    })
  } catch {}
}

function queueSaveWindowState() {
  if (saveWindowTimer) clearTimeout(saveWindowTimer)
  saveWindowTimer = setTimeout(saveWindowState, 350)
}

function buildApplicationMenu() {
  const template = [
    {
      label: APP_NAME,
      submenu: [
        { role: 'about', label: `关于 ${APP_NAME}` },
        { type: 'separator' },
        { label: '偏好设置…', accelerator: 'Command+,', click: () => openMainWindowPage('settings') },
        { type: 'separator' },
        { role: 'services', label: '服务' },
        { type: 'separator' },
        { role: 'hide', label: `隐藏 ${APP_NAME}` },
        { role: 'hideOthers', label: '隐藏其他' },
        { role: 'unhide', label: '全部显示' },
        { type: 'separator' },
        { role: 'quit', label: `退出 ${APP_NAME}` },
      ],
    },
    {
      label: '编辑',
      submenu: [
        { role: 'undo', label: '撤销' },
        { role: 'redo', label: '重做' },
        { type: 'separator' },
        { role: 'cut', label: '剪切' },
        { role: 'copy', label: '复制' },
        { role: 'paste', label: '粘贴' },
        { role: 'selectAll', label: '全选' },
      ],
    },
    {
      label: '窗口',
      submenu: [
        { label: '打开控制台', accelerator: 'Command+0', click: () => showMainWindow() },
        { type: 'separator' },
        { role: 'minimize', label: '最小化' },
        { role: 'zoom', label: '缩放' },
        { type: 'separator' },
        { role: 'front', label: '前置全部窗口' },
      ],
    },
    {
      label: '帮助',
      submenu: [
        {
          label: '打开数据目录',
          click: () => { if (runtimeApp?.runtime?.homeDir) void shell.openPath(runtimeApp.runtime.homeDir) },
        },
        {
          label: '系统登录项设置',
          click: () => { void shell.openExternal('x-apple.systempreferences:com.apple.LoginItems-Settings.extension') },
        },
      ],
    },
  ]
  Menu.setApplicationMenu(Menu.buildFromTemplate(template))
}

function desktopInfo() {
  return {
    platform: process.platform,
    isElectron: true,
    version: app.getVersion(),
    packaged: app.isPackaged,
    loginItemSupported: app.isPackaged,
    openAtLogin: loginItemEnabled(),
    wasOpenedAtLogin: wasStartedAtLogin(),
    onboardingComplete: Boolean(desktopState.onboardingComplete),
    migrated: Boolean(desktopState.migrated),
    migrationNote: String(desktopState.migrationNote || ''),
    dataDir: runtimeApp?.runtime?.homeDir || '',
    secureStorage: identityVault?.status?.() || {
      available: false,
      verified: false,
      backend: 'unavailable',
      encrypted: false,
      legacyPlaintext: false,
      error: '',
    },
  }
}

function registerIpc() {
  ipcMain.handle('desktop:get-info', () => desktopInfo())
  ipcMain.handle('desktop:set-open-at-login', (_event, enabled) => {
    const actual = setLoginItem(Boolean(enabled))
    updateState(desktopStateFile, { openAtLoginPreference: Boolean(enabled) })
    rebuildTrayMenu()
    mainWindow?.webContents.send('desktop:state-changed')
    return { ...desktopInfo(), openAtLogin: actual }
  })
  ipcMain.handle('desktop:complete-onboarding', (_event, { openAtLogin } = {}) => {
    if (openAtLogin !== undefined) setLoginItem(Boolean(openAtLogin))
    desktopState = updateState(desktopStateFile, { onboardingComplete: true })
    rebuildTrayMenu()
    mainWindow?.webContents.send('desktop:state-changed')
    return desktopInfo()
  })
  ipcMain.handle('desktop:open-data-dir', async () => {
    const dir = runtimeApp?.runtime?.homeDir
    if (!dir) return false
    return (await shell.openPath(dir)) === ''
  })
  ipcMain.handle('desktop:open-login-items-settings', async () => {
    if (process.platform !== 'darwin') return false
    try {
      await shell.openExternal('x-apple.systempreferences:com.apple.LoginItems-Settings.extension')
      return true
    } catch {
      return false
    }
  })
}

function configureSessionSecurity() {
  const ses = session.defaultSession
  ses.setPermissionRequestHandler((_webContents, permission, callback) => {
    callback(ALLOWED_CLIPBOARD_PERMISSIONS.has(permission))
  })
  ses.setPermissionCheckHandler((_webContents, permission) => ALLOWED_CLIPBOARD_PERMISSIONS.has(permission))
}

function attachWindowSecurity(window) {
  window.webContents.setWindowOpenHandler(({ url }) => {
    try {
      const parsed = new URL(url)
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') void shell.openExternal(url)
    } catch {}
    return { action: 'deny' }
  })
  window.webContents.on('will-navigate', (event, url) => {
    const consoleOrigin = runtimeApp?.consoleUrl ? new URL(runtimeApp.consoleUrl).origin : ''
    let origin = ''
    try { origin = new URL(url).origin } catch {}
    if (origin && consoleOrigin && origin === consoleOrigin) return
    event.preventDefault()
    try {
      const parsed = new URL(url)
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') void shell.openExternal(url)
    } catch {}
  })
}

async function createMainWindow(startHidden) {
  ensureDesktopState()
  desktopState = readState(desktopStateFile)
  const savedWindow = windowStateFrom(desktopState)
  const position = normalizeWindowPosition(savedWindow, screen.getAllDisplays().map((display) => display.workArea))

  mainWindow = new BrowserWindow({
    width: savedWindow.width,
    height: savedWindow.height,
    ...(position.x !== undefined ? { x: position.x, y: position.y } : {}),
    minWidth: 780,
    minHeight: 560,
    show: false,
    title: APP_NAME,
    backgroundColor: '#F3F5F8',
    autoHideMenuBar: process.platform !== 'darwin',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      devTools: !app.isPackaged,
      spellcheck: false,
    },
  })

  attachWindowSecurity(mainWindow)
  mainWindow.webContents.on('did-finish-load', () => {
    if (pendingNavigatePage) {
      const page = pendingNavigatePage
      pendingNavigatePage = ''
      mainWindow.webContents.send('desktop:navigate', page)
    }
  })

  mainWindow.once('ready-to-show', () => {
    if (savedWindow.maximized) mainWindow.maximize()
    if (!startHidden) showMainWindow()
  })

  mainWindow.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault()
      hideMainWindow()
    }
  })
  mainWindow.on('closed', () => { mainWindow = null })
  mainWindow.on('resize', queueSaveWindowState)
  mainWindow.on('move', queueSaveWindowState)
  mainWindow.on('maximize', queueSaveWindowState)
  mainWindow.on('unmaximize', queueSaveWindowState)
  mainWindow.on('show', syncDockVisibility)
  mainWindow.on('hide', syncDockVisibility)

  if (startHidden) syncDockVisibility()
  await mainWindow.loadURL(runtimeApp.consoleUrl)
}

async function boot() {
  if (!gotSingleInstanceLock) return
  ensureDesktopState()
  desktopState = readState(desktopStateFile)

  const isMac = process.platform === 'darwin'
  let runtimeHome
  if (isMac) {
    const prepared = prepareDesktopHome({ appDataDir: app.getPath('appData'), logger: console })
    runtimeHome = prepared.homeDir
    identityVault = createIdentityVault({ homeDir: runtimeHome, safeStorage, logger: console })

    let migrationNote = ''
    if (prepared.migration === 'copied') {
      migrationNote = '已把旧版本数据迁移到 macOS 应用数据目录，并通过钥匙串加密设备凭据。'
    } else if (prepared.migration === 'fallback-legacy') {
      migrationNote = '旧数据目录迁移失败，暂时继续使用 ~/.acd-remote；设备凭据仍由钥匙串保护。'
    }
    try {
      if (prepared.importIdentityFrom && fs.existsSync(prepared.importIdentityFrom)) {
        const imported = identityVault.importLegacy(prepared.importIdentityFrom)
        if (imported) migrationNote = `${migrationNote}${migrationNote ? ' ' : ''}设备身份已从旧明文文件迁入钥匙串。`
      }
      // 新目录若意外残留明文身份文件，同样在成功加密后清理。
      const localLegacy = path.join(runtimeHome, 'state', 'gateway-identity.json')
      if (fs.existsSync(localLegacy)) identityVault.importLegacy(localLegacy)
    } catch (error) {
      migrationNote = `账号凭据迁移到钥匙串失败：${String(error?.message || error)}`
      console.warn(`[acdRemote:electron] ${migrationNote}`)
    }
    desktopState = updateState(desktopStateFile, {
      migrated: prepared.migration === 'copied' || Boolean(desktopState.migrated),
      migrationNote,
    })
  } else {
    // 第一版只对 macOS 启用钥匙串保险库与标准目录迁移，其他平台保留原行为。
    runtimeHome = path.join(os.homedir(), '.acd-remote')
  }

  registerIpc()
  configureSessionSecurity()
  buildApplicationMenu()

  const entryUrl = pathToFileURL(path.join(__dirname, '..', 'acd-remote.mjs')).href
  const { launchAcdRemote } = await import(entryUrl)
  const modulesRoot = app.isPackaged
    ? path.join(process.resourcesPath, 'modules')
    : path.join(__dirname, '..', 'modules')
  runtimeApp = await launchAcdRemote({
    homeDir: runtimeHome,
    autoStart: true,
    openBrowser: false,
    ...(identityVault ? { identityStore: identityVault } : {}),
    openExternal: (url) => shell.openExternal(url),
    virtualScreenRoot: path.join(modulesRoot, 'virtual-screen'),
    hostScreenRoot: path.join(modulesRoot, 'host-screen'),
    logger: {
      info: (message) => console.log(message),
      warn: (message) => console.warn(message),
      error: (message) => console.error(message),
    },
  })
  runtimeApp.runtime.on('status', handleRelayTransition)

  const startHidden = wasStartedAtLogin() || process.argv.includes('--hidden')
  await createMainWindow(startHidden)

  tray = new Tray(trayIcon())
  tray.on('click', () => {
    if (process.platform === 'darwin') {
      if (mainWindow?.isVisible()) hideMainWindow()
      else showMainWindow()
    } else {
      showMainWindow()
    }
  })
  tray.on('right-click', () => {
    if (tray && trayMenu) tray.popUpContextMenu(trayMenu)
  })
  tray.on('double-click', showMainWindow)
  rebuildTrayMenu()
  handleRelayTransition(runtimeApp.runtime.getStatus())

  app.on('activate', () => {
    if (mainWindow) showMainWindow()
    else if (runtimeApp) void createMainWindow(false)
  })
}

if (gotSingleInstanceLock) {
  app.whenReady().then(boot).catch((error) => {
    console.error('[acdRemote:electron] 启动失败:', error)
    dialog.showErrorBox('acdRemote 启动失败', String(error?.message || error))
    isQuitting = true
    app.quit()
  })
}

app.on('window-all-closed', () => {
  // 中继客户端常驻菜单栏；只有显式“退出”才结束进程。
  if (isQuitting) app.quit()
})

app.on('before-quit', (event) => {
  isQuitting = true
  if (!runtimeApp) return
  if (shutdownStarted) {
    event.preventDefault()
    return
  }
  event.preventDefault()
  shutdownStarted = true
  const target = runtimeApp
  runtimeApp = null
  void (async () => {
    try { await target.shutdown() } catch {}
    app.exit(0)
  })()
})

app.on('will-quit', () => {
  if (tray) {
    try { tray.destroy() } catch {}
    tray = null
  }
})
