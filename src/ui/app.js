const $ = (sel) => document.querySelector(sel)
const $$ = (sel) => [...document.querySelectorAll(sel)]

let currentStatus = null
let allLogs = []
let forceAuthScreen = false
let toastTimer = null
let desktopInfo = null
let virtualScreenStarting = false
let hostScreenBusy = false

const queryToken = new URLSearchParams(location.search).get('token') || ''
// 桌面端启动时用一次性查询 token 换取 HttpOnly Cookie，随后把 token 从地址栏/历史记录中移除。
if (window.acdDesktop && queryToken && window.history?.replaceState) {
  window.history.replaceState({}, '', location.pathname)
}

function authHeaders() {
  const h = { 'content-type': 'application/json' }
  if (queryToken) h['x-acd-token'] = queryToken
  return h
}

async function api(path, { method = 'GET', body = null } = {}) {
  const res = await fetch(path, {
    method,
    headers: authHeaders(),
    ...(body !== null ? { body: JSON.stringify(body) } : {}),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || data.message || `请求失败 (${res.status})`)
  }
  return data
}

function showToast(msg) {
  const el = $('#toast')
  el.textContent = msg
  el.hidden = false
  if (toastTimer) clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { el.hidden = true }, 2400)
}

function setAuthAlert(kind, msg) {
  const errEl = $('#auth-error')
  const okEl = $('#auth-notice')
  errEl.hidden = true
  okEl.hidden = true
  if (!msg) return
  if (kind === 'error') {
    errEl.textContent = msg
    errEl.hidden = false
  } else {
    okEl.textContent = msg
    okEl.hidden = false
  }
}

function pillClassForLane(state) {
  if (state === 'connected') return 'ok'
  if (state === 'connecting' || state === 'reconnecting') return 'warn'
  if (state === 'error' || state === 'auth_failed') return 'err'
  return 'off'
}

function formatTime(ts) {
  const d = new Date(ts)
  return d.toTimeString().slice(0, 8)
}

function storageBackendLabel(info) {
  const backend = info?.secureStorage?.backend || ''
  if (backend === 'macos-keychain') return 'macOS 钥匙串'
  if (backend === 'windows-dpapi') return 'Windows DPAPI'
  if (backend === 'linux-keyring') return 'Linux 系统密钥环'
  return backend || '未知'
}

function renderDesktopInfo(info) {
  desktopInfo = info
  if (!info || !window.acdDesktop) return
  if (info.platform !== 'darwin') {
    $('#desktop-panel').hidden = true
    $('#desktop-onboarding').hidden = true
    return
  }

  $('#desktop-panel').hidden = false
  const storage = info.secureStorage || {}
  const storageVerified = storage.verified === true
  const storageUnavailable = storageVerified && storage.available === false
  const storageLabel = !storageVerified ? '首次使用时验证' : storage.available ? '已启用' : '不可用'
  const pill = $('#desktop-storage-pill')
  pill.className = `state-pill ${storageUnavailable ? 'err' : 'ok'}`
  pill.textContent = !storageVerified ? '系统钥匙串' : storage.available ? storage.encrypted ? '钥匙串已加密' : '钥匙串就绪' : '安全存储不可用'
  $('#desktop-version').textContent = `${info.version || '--'} · ${info.packaged ? '安装包' : '开发模式'}`
  $('#desktop-storage-backend').textContent = `${storageBackendLabel(info)} · ${storageLabel}`
  $('#desktop-migration-state').textContent = info.migrated ? '已迁移' : '全新安装'
  $('#desktop-login-item-state').textContent = info.openAtLogin ? '已启用' : '未启用'
  $('#chk-open-at-login').checked = Boolean(info.openAtLogin)
  $('#chk-open-at-login').disabled = info.loginItemSupported === false
  const migrationNote = $('#desktop-migration-note')
  migrationNote.hidden = !info.migrationNote
  migrationNote.textContent = info.migrationNote || ''

  const onboarding = $('#desktop-onboarding')
  onboarding.hidden = Boolean(info.onboardingComplete)
  const onboardingPill = $('#onboarding-storage-pill')
  onboardingPill.className = `state-pill ${storageUnavailable ? 'err' : 'ok'}`
  onboardingPill.textContent = !storageVerified ? '将使用系统钥匙串' : storage.available ? '钥匙串已就绪' : '安全存储不可用'
  $('#onboarding-login-item').checked = info.onboardingComplete ? Boolean(info.openAtLogin) : true
  $('#onboarding-login-item').disabled = info.loginItemSupported === false
  const onboardingNote = $('#onboarding-migration-note')
  onboardingNote.hidden = !info.migrationNote
  onboardingNote.textContent = info.migrationNote || ''
}

async function refreshDesktopInfo() {
  if (!window.acdDesktop) return
  try {
    renderDesktopInfo(await window.acdDesktop.getInfo())
  } catch (err) {
    console.error('读取桌面客户端信息失败:', err)
  }
}

function showPage(target) {
  if (!['overview', 'settings', 'logs'].includes(target)) return
  $$('[data-page]').forEach((b) => b.classList.toggle('active', b.dataset.page === target))
  for (const name of ['overview', 'settings', 'logs']) {
    $(`#page-${name}`).hidden = name !== target
  }
}

function renderLogs() {
  const filter = $('#log-filter').value
  const lines = allLogs
    .filter((item) => {
      if (filter === 'error') return item.level === 'error'
      if (filter === 'warn') return item.level === 'warn' || item.level === 'error'
      return true
    })
    .map((item) => `[${formatTime(item.ts)}] [${item.level.toUpperCase()}] ${item.message}`)
  const out = $('#log-output')
  out.textContent = lines.join('\n') || '暂无日志'
  out.scrollTop = out.scrollHeight
}

const AGENT_ORDER = ['dsh', 'antigravity', 'codex', 'hermes']
const pendingAgentActions = new Set()

function remoteStateLabel(info) {
  if (!info) return { cls: 'off', text: '未分配' }
  if (info.active) {
    const rt = info.lanes?.rt || info.state
    if (rt === 'connected') return { cls: 'ok', text: '节点在线' }
    if (rt === 'connecting' || rt === 'reconnecting') return { cls: 'warn', text: '连接中' }
    return { cls: 'warn', text: rt || '启动中' }
  }
  if (info.error) return { cls: 'err', text: '分配失败' }
  if (info.assigned) return { cls: 'warn', text: info.disabled ? '已暂停' : '已保留（离线）' }
  if (info.disabled) return { cls: 'off', text: '已解绑' }
  return { cls: 'off', text: '未分配' }
}

async function copyText(text) {
  if (!text) return
  await navigator.clipboard?.writeText(text).catch(() => {})
  showToast('已复制到剪贴板')
}

async function triggerAgentRemoteAction(agentType, action) {
  const key = `${agentType}:${action}`
  if (pendingAgentActions.has(key)) return
  pendingAgentActions.add(key)
  if (currentStatus) renderStatus(currentStatus)
  try {
    const res = await api(`/api/remotes/${agentType}/${action}`, { method: 'POST' })
    renderStatus(res.status)
    if (action === 'unbind') {
      showToast(res.serverWarning || (res.hostId ? `已解绑 ${res.hostId}` : '已禁用该 Agent 自动分配'))
    } else {
      showToast(res.message || '已更新 Agent 节点分配策略')
    }
  } catch (err) {
    showToast(err.message || '操作失败')
  } finally {
    pendingAgentActions.delete(key)
    if (currentStatus) renderStatus(currentStatus)
  }
}

function renderAgentRemoteBox(agentType, info, relayMode) {
  const box = $(`#remote-${agentType}`)
  if (!box) return
  box.textContent = ''
  if (relayMode !== 'multi') {
    box.hidden = true
    return
  }
  box.hidden = false
  const st = remoteStateLabel(info)
  const top = document.createElement('div')
  top.className = 'agent-remote-top'
  const title = document.createElement('span')
  title.className = 'muted'
  title.textContent = info?.assigned ? `专属节点 · ${info.hostId}` : (info?.online ? '待分配专属 remote' : '上线后自动分配 remote')
  const badge = document.createElement('span')
  badge.className = `state-pill ${st.cls}`
  badge.textContent = st.text
  top.append(title, badge)
  box.appendChild(top)

  if (info?.publicUrl) {
    const urlRow = document.createElement('div')
    urlRow.className = 'agent-remote-url'
    const code = document.createElement('code')
    code.className = 'mono'
    code.textContent = info.publicUrl
    code.title = info.publicUrl
    const copyBtn = document.createElement('button')
    copyBtn.type = 'button'
    copyBtn.className = 'copy-btn'
    copyBtn.textContent = '复制'
    copyBtn.addEventListener('click', () => { void copyText(info.publicUrl) })
    urlRow.append(code, copyBtn)
    box.appendChild(urlRow)
  }

  const errText = info?.error || info?.authError?.detail || info?.lastError || ''
  if (errText && (!info?.active || info?.authError)) {
    const errEl = document.createElement('div')
    errEl.className = 'agent-remote-err'
    errEl.textContent = errText
    box.appendChild(errEl)
  }

  const actions = document.createElement('div')
  actions.className = 'agent-remote-actions'
  const busyUnbind = pendingAgentActions.has(`${agentType}:unbind`)
  const busyBind = pendingAgentActions.has(`${agentType}:bind`)
  if (info?.assigned || (!info?.disabled && info?.active)) {
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'btn ghost mini'
    btn.disabled = busyUnbind
    btn.textContent = busyUnbind ? '解绑中…' : '解绑 remote'
    btn.addEventListener('click', () => { void triggerAgentRemoteAction(agentType, 'unbind') })
    actions.appendChild(btn)
  } else if (info?.disabled || info?.error) {
    const btn = document.createElement('button')
    btn.type = 'button'
    btn.className = 'btn ghost mini'
    btn.disabled = busyBind
    btn.textContent = busyBind ? '处理中…' : (info?.disabled ? '启用自动分配' : '重试分配')
    btn.addEventListener('click', () => { void triggerAgentRemoteAction(agentType, 'bind') })
    actions.appendChild(btn)
  }
  if (actions.childNodes.length > 0) box.appendChild(actions)
}

function renderSettingsRemotes(status) {
  const list = $('#agent-remotes-list')
  const summary = $('#agent-remotes-summary')
  const panel = $('#agent-remotes-panel')
  if (!list || !summary || !panel) return
  const isMulti = status.relay?.mode === 'multi'
  panel.hidden = !status.account?.loggedIn && !isMulti
  list.textContent = ''
  if (!isMulti) {
    summary.textContent = status.relay?.mode === 'single' ? '当前为单节点兼容模式' : '纯局域网模式，未登录账号'
    const p = document.createElement('p')
    p.className = 'muted'
    p.textContent = status.account?.hostId ? `固定节点：${status.account.hostId}` : '登录后将根据在线 Agent 自动分配独立 remote'
    list.appendChild(p)
    return
  }
  const remotes = status.relay?.remotes || {}
  summary.textContent = `已分配 ${status.relay?.assignedCount || 0} 个 · 当前在线 ${status.relay?.connectedCount || 0} 个`
  for (const agentType of AGENT_ORDER) {
    const info = remotes[agentType]
    if (!info) continue
    const row = document.createElement('div')
    row.className = 'diag-row'
    const left = document.createElement('div')
    const title = document.createElement('div')
    title.className = 'diag-title'
    title.textContent = `${info.label}${info.online ? '（本机在线）' : '（本机离线）'}`
    const detail = document.createElement('div')
    detail.className = 'diag-detail mono'
    detail.textContent = info.publicUrl
      ? `${info.hostId} · ${info.publicUrl}`
      : info.error
        ? `错误：${info.error}`
        : info.disabled
          ? '已手动解绑，已暂停自动分配'
          : '等待上线后自动分配'
    left.append(title, detail)

    const right = document.createElement('div')
    right.className = 'inline-actions'
    const st = remoteStateLabel(info)
    const pill = document.createElement('span')
    pill.className = `state-pill ${st.cls}`
    pill.textContent = st.text
    right.appendChild(pill)

    if (info.publicUrl) {
      const copyBtn = document.createElement('button')
      copyBtn.type = 'button'
      copyBtn.className = 'btn ghost mini'
      copyBtn.textContent = '复制'
      copyBtn.addEventListener('click', () => { void copyText(info.publicUrl) })
      right.appendChild(copyBtn)
    }
    if (info.assigned) {
      const unbindBtn = document.createElement('button')
      unbindBtn.type = 'button'
      unbindBtn.className = 'btn danger mini'
      unbindBtn.disabled = pendingAgentActions.has(`${agentType}:unbind`)
      unbindBtn.textContent = '解绑'
      unbindBtn.addEventListener('click', () => { void triggerAgentRemoteAction(agentType, 'unbind') })
      right.appendChild(unbindBtn)
    } else if (info.disabled || info.error) {
      const bindBtn = document.createElement('button')
      bindBtn.type = 'button'
      bindBtn.className = 'btn ghost mini'
      bindBtn.disabled = pendingAgentActions.has(`${agentType}:bind`)
      bindBtn.textContent = '启用'
      bindBtn.addEventListener('click', () => { void triggerAgentRemoteAction(agentType, 'bind') })
      right.appendChild(bindBtn)
    }

    row.append(left, right)
    list.appendChild(row)
  }
}

function renderStatus(status) {
  currentStatus = status
  const acct = status.account || {}
  const showAuth = forceAuthScreen || (!acct.loggedIn && !status.running)
  $('#auth-view').hidden = !showAuth
  $('#app-view').hidden = showAuth
  $('#auth-platform-info').textContent = `${status.platform} · ${status.nodeVersion}`

  // Sidebar
  const rtState = status.relay?.lanes?.rt || 'stopped'
  const isMulti = status.relay?.mode === 'multi'
  const sideDot = $('#side-dot')
  sideDot.className = 'status-dot ' + (
    status.running && (!acct.loggedIn || rtState === 'connected' || (isMulti && status.relay?.activeCount === 0))
      ? 'ok'
      : status.running
        ? 'warn'
        : ''
  )
  $('#side-device').textContent = acct.deviceName || status.hostname || '本机节点'
  $('#side-email').textContent = acct.email || (acct.loggedIn ? acct.hostId : '纯局域网模式')

  // Overview hero
  const toggleBtn = $('#btn-toggle-relay')
  toggleBtn.textContent = status.starting ? '启动中…' : (status.running ? '停止中继' : '启动中继')
  toggleBtn.className = `btn ${status.running ? 'ghost' : 'primary'}`
  toggleBtn.disabled = Boolean(status.starting)

  const heroDot = $('#hero-dot')
  heroDot.className = 'status-dot large ' + (
    status.running && (rtState === 'connected' || (isMulti && status.relay?.activeCount === 0))
      ? 'ok'
      : status.running
        ? 'warn'
        : status.lastError ? 'err' : ''
  )
  $('#hero-state').textContent = status.starting
    ? '正在启动…'
    : !status.running
      ? '已停止'
      : !acct.loggedIn
        ? `局域网代理运行中 (127.0.0.1:${status.localPort})`
        : isMulti
          ? (status.relay?.connectedCount > 0
            ? `${status.relay.connectedCount} / ${status.relay.activeCount} 个 Agent 节点在线`
            : status.relay?.activeCount > 0
              ? `正在连接 ${status.relay.activeCount} 个 Agent 节点…`
              : `已登录，等待 Agent 上线后自动分配（已保留 ${status.relay?.assignedCount || 0} 个）`)
          : rtState === 'connected'
            ? '单节点中继已在线'
            : '正在连接中继…'

  $('#hero-fp').textContent = status.security?.fingerprint ? `指纹 ${status.security.fingerprint}` : '指纹待生成'
  $('#hero-e2e-pill').textContent = status.security?.e2eStrict ? 'E2EE 严格零知识' : 'E2EE 标准模式'
  $('#hero-host-label').textContent = isMulti ? '节点分配' : '设备 ID'
  $('#hero-host-id').textContent = isMulti
    ? `已分配 ${status.relay?.assignedCount || 0} 个 / 在线 ${status.relay?.connectedCount || 0} 个（按 Agent 独立）`
    : (acct.hostId || '未绑定账号')
  $('#hero-public-url').textContent = status.relay?.publicEntryUrl || (isMulti ? 'Agent 上线后在下方卡片查看' : '登录后自动分配')
  $('#hero-lan-url').textContent = status.relay?.manualLanUrl || `http://127.0.0.1:${status.localPort}`
  $('#guide-device-name').textContent = acct.deviceName || status.hostname || '当前设备'
  $('#overview-subtitle').textContent = status.lastError
    ? `上次错误：${status.lastError}`
    : `${status.hostname} (${status.platform}) · 本地 E2EE 代理端口 ${status.localPort}`

  // 3 Agents
  const dsh = status.agents?.dsh || {}
  $('#badge-dsh').className = `state-pill ${dsh.available ? 'ok' : 'off'}`
  $('#badge-dsh').textContent = dsh.available ? '已挂载' : '未运行'
  $('#detail-dsh').textContent = dsh.available
    ? `已自动对接本地 DSH 服务（${dsh.host}:${dsh.port}），无需重启。`
    : '未检测到运行中的 dsh web，启动后会自动发现挂载（不影响其他两端）。'
  $('#meta-dsh').textContent = dsh.available ? `http://${dsh.host}:${dsh.port}` : '自动发现模式'

  const agy = status.agents?.antigravity || {}
  $('#badge-agy').className = `state-pill ${agy.available ? 'ok' : 'off'}`
  $('#badge-agy').textContent = agy.available ? '在线' : '未运行'
  $('#detail-agy').textContent = agy.available
    ? `已挂载 Antigravity ${agy.transportMode === 'DESKTOP_HUB' ? '桌面 Hub' : '常驻服务'}，实时流走 WS 隧道。`
    : '未检测到运行中的 language_server，打开 Antigravity 桌面版后自动接入。'
  $('#meta-agy').textContent = agy.available ? `v${agy.lsVersion || 'unknown'} · 端口 ${agy.httpPort}` : 'CSRF 仅宿主机本地注入'

  const codex = status.agents?.codex || {}
  const codexRunning = Boolean(codex.running)
  const codexInstalled = Boolean(codex.installed ?? codex.available)
  $('#badge-codex').className = `state-pill ${codexRunning ? 'ok' : 'off'}`
  $('#badge-codex').textContent = codexRunning ? '在线' : '未运行'
  $('#detail-codex').textContent = codexRunning
    ? (codex.daemonReused
      ? '已复用运行中的共享 Codex app-server，不会重启现有进程。'
      : codex.desktopRunning
        ? '已检测到 Codex 桌面版运行中；首次连接时将按需启动共享 app-server，不会关闭或接管桌面版。'
        : '已检测到 Codex 服务运行中，可按需接入共享 app-server。')
    : codexInstalled
      ? '未检测到运行中的 Codex 桌面版或守护进程；已检测到 Codex，首次连接时可按需启动共享 app-server。'
      : '未检测到运行中的 Codex 桌面版或 codex CLI。'
  const codexTransport = codex.transportMode === 'CODEX_APP_SERVER'
    ? (codexRunning ? '桌面版在线 · 独立共享 app-server（按需启动）' : '未运行 · 独立共享 app-server（按需启动）')
    : codex.transportMode === 'DESKTOP_SHARED_PROXY'
      ? '共享控制通道（在线）'
      : codex.transportMode
  $('#meta-codex').textContent = (codexRunning || codexInstalled) ? codexTransport : '绝不强制重启运行中守护进程'

  const hermes = status.agents?.hermes || {}
  const hermesPillClass = hermes.available
    ? (hermes.authConfigured ? 'ok' : 'warn')
    : 'off'
  $('#badge-hermes').className = `state-pill ${hermesPillClass}`
  $('#badge-hermes').textContent = !hermes.available
    ? '未运行'
    : !hermes.authConfigured
      ? '待设密码'
      : hermes.running ? '在线' : '就绪'
  $('#detail-hermes').textContent = !hermes.available
    ? '未检测到运行中的 hermes gateway 或 CLI，启动后自动通过本地控制套接字接入。'
    : !hermes.authConfigured
      ? '已检测到 Hermes，但尚未配置账号密码；请在「账号与中继」页设置供手机端 Quay 验证的用户名与密码。'
      : hermes.running
        ? `已挂载 Hermes Gateway（${hermes.apiOrigin || hermes.transportMode}），手机端通过账号 ${hermes.username} 认证。`
        : `已检测到 Hermes CLI，手机端使用账号 ${hermes.username} 连接时按需拉起。`
  $('#meta-hermes').textContent = hermes.available
    ? `${hermes.codeVersion ? `v${hermes.codeVersion} · ` : ''}${hermes.transportMode}${hermes.authConfigured ? ` · 账号 ${hermes.username}` : ' · 未设账号密码'}`
    : 'E2EE + Hermes 账号密码校验'

  const remoteMap = status.relay?.remotes || {}
  for (const agentType of AGENT_ORDER) {
    renderAgentRemoteBox(agentType, remoteMap[agentType] || null, status.relay?.mode || 'local')
  }

  const vs = status.virtualScreen || {}
  const vsAvailable = Boolean(vs.available)
  const vsPending = virtualScreenStarting || Boolean(vs.starting)
  const vsUnsupported = !vsAvailable && !vsPending && vs.autoStartable === false
  const vsProvisioning = !vsAvailable && vs.provisioning && typeof vs.provisioning === 'object'
    && vs.provisioning.phase && vs.provisioning.phase !== 'idle'
    ? vs.provisioning
    : null
  const vsCapabilities = Array.isArray(vs.capabilities) ? vs.capabilities : []
  const vsBadge = $('#badge-vs')
  vsBadge.className = `state-pill ${vsAvailable ? 'ok' : vsPending ? 'warn' : vsUnsupported ? 'err' : 'off'}`
  vsBadge.textContent = vsAvailable ? '在线' : vsPending ? '启动中' : vsUnsupported ? '不可用' : '待启动'
  $('#detail-vs').textContent = vsAvailable
    ? `内置 BotScreen 已在线${vs.frameRate ? ` · ${vs.frameRate}fps` : ''}${vs.quality ? ` · ${vs.quality}` : ''}；沿用 DSH 的屏幕与输入接口。`
    : vsPending
      ? '正在准备并启动内置虚拟屏服务，首次启动可能需要准备 VM 镜像…'
      : vsUnsupported
        ? `无法启动虚拟屏：${vs.error || '当前平台不支持内置虚拟屏'}`
        : '内置 BotScreen 待启动；首次打开虚拟屏时会自动准备，也可手动启动。'
  const provisionText = vsProvisioning
    ? ` · ${vsProvisioning.phase || '准备'}${Number.isFinite(Number(vsProvisioning.percent)) ? ` ${Math.round(Number(vsProvisioning.percent))}%` : ''}`
    : ''
  $('#meta-vs').textContent = `${vs.gatewayUrl || 'http://127.0.0.1:6200'} · ${vs.backend || '内置 VM'}${vsCapabilities.includes('xtest_input') ? ' · 支持输入回传' : ''}${provisionText}`
  const vsStartButton = $('#btn-vs-start')
  vsStartButton.hidden = vsAvailable || vsPending || vsUnsupported
  vsStartButton.disabled = vsPending
  vsStartButton.textContent = vsPending ? '正在启动…' : '启动虚拟屏'

  const hs = status.hostScreen
  const hsEnabled = Boolean(hs?.enabled)
  const hsAvailable = Boolean(hs?.available)
  const hsRunning = Boolean(hs?.running)
  const hsBusy = hostScreenBusy || Boolean(hs?.provisioning?.phase && !['idle', 'ready'].includes(hs.provisioning.phase) && !hsRunning)
  const hsBadge = $('#badge-host')
  hsBadge.className = `state-pill ${!hs ? 'off' : !hsEnabled ? 'off' : hsRunning ? 'ok' : hsBusy ? 'warn' : hsAvailable ? 'warn' : 'err'}`
  hsBadge.textContent = !hs ? '未初始化' : !hsEnabled ? '未开启' : hsRunning ? '在线' : hsBusy ? '准备中' : hsAvailable ? '已启用' : '不可用'
  if (!hs) {
    $('#detail-host').textContent = '内置主屏幕模块未就绪；启动中继后可用。'
    $('#meta-host').textContent = 'macOS ScreenCaptureKit / Windows DXGI / Linux X11'
    $('#btn-host-toggle').hidden = true
  } else {
    const hsConfig = hs.config || {}
    const hsStream = hs.stream || {}
    const hsPlatform = hs.platform === 'darwin'
      ? 'macOS ScreenCaptureKit'
      : hs.platform === 'win32'
        ? 'Windows DXGI'
        : hs.platform === 'linux'
          ? 'Linux X11'
          : (hs.platform || '原生采集')
    const provisioningMessage = hs.provisioning?.message || hs.provisioning?.error || ''
    $('#detail-host').textContent = !hsEnabled
      ? '默认关闭。开启后已配对设备可查看本机屏幕并回传输入；首次使用可能需要授予系统屏幕录制权限。'
      : !hsAvailable
        ? `无法共享主屏幕：${hs.unavailableReason || provisioningMessage || '当前环境未找到可用的屏幕采集后端'}`
        : hsRunning
          ? `正在共享物理主屏幕${hs.viewers ? ` · ${hs.viewers} 个观看端` : ''}${hsStream.width ? ` · ${hsStream.width}×${hsStream.height}@${hsStream.fps || hsConfig.fps || 30}` : ''}${hs.holder ? ` · ${hs.holder.label || '观看端'}已接管` : ''}`
          : hsBusy
            ? (provisioningMessage || '正在准备原生屏幕采集组件，首次使用可能需要编译或下载…')
            : '已启用，等待观看端连接。'
    $('#meta-host').textContent = `${hsPlatform} · ${hsConfig.fps || 30}fps · ${Math.round(Number(hsConfig.bitrateKbps || 10000) / 1000)}Mbps${hsStream.backend ? ` · ${hsStream.backend}` : ''}`
    const hostToggle = $('#btn-host-toggle')
    hostToggle.hidden = false
    hostToggle.disabled = hostScreenBusy
    hostToggle.className = `btn ${hsEnabled ? 'danger' : 'ghost'}`
    hostToggle.textContent = hostScreenBusy ? '正在处理…' : hsEnabled ? '关闭主屏幕' : '开启主屏幕'
  }

  // Lanes
  const lanes = status.relay?.lanes || {}
  for (const name of ['rt', 'bulk', 'media']) {
    const val = lanes[name] || 'stopped'
    const el = $(`#lane-${name}`)
    el.className = `state-pill ${pillClassForLane(val)}`
    el.textContent = val
  }
  const lanCount = status.relay?.lanEndpoints?.length || 0
  $('#lane-lan').className = `state-pill ${lanCount > 0 ? 'ok' : 'off'}`
  $('#lane-lan').textContent = lanCount > 0 ? `${lanCount} 个端点` : (status.settings?.lanDirect ? '待启动' : '已关闭')
  $('#lanes-summary').textContent = `故障转移 ${status.relay?.failoverCount || 0} 次 · 重连 ${status.relay?.reconnects || 0} 次`

  // Settings view
  $('#set-email').textContent = acct.email || (acct.authKind === 'manual' ? '自建中转凭据' : '未登录')
  $('#set-device-name').textContent = acct.deviceName || '--'
  $('#set-host-id').textContent = isMulti
    ? `按在线 Agent 独立分配（已分配 ${status.relay?.assignedCount || 0} 个）`
    : (acct.hostId || '--')
  $('#set-gateway-url').textContent = status.relay?.activeGatewayUrl || acct.gatewayUrl || '--'
  $('#set-home-dir').textContent = status.homeDir || '--'
  $('#set-runtime-env').textContent = `${status.platform} · ${status.nodeVersion}`
  renderSettingsRemotes(status)

  const settingsForm = $('#form-settings')
  if (document.activeElement?.closest('#form-settings') !== settingsForm) {
    settingsForm.localPort.value = status.settings?.localPort ?? 44698
    settingsForm.lanPort.value = status.settings?.lanPort ?? 0
    settingsForm.dshPort.value = status.settings?.dshPort ?? 0
    settingsForm.dshLog.value = status.settings?.dshLog ?? ''
    settingsForm.hermesPort.value = status.settings?.hermesPort ?? 0
    settingsForm.hermesHome.value = status.settings?.hermesHome ?? ''
    settingsForm.lanDirect.checked = Boolean(status.settings?.lanDirect)
    settingsForm.e2eStrict.checked = Boolean(status.settings?.e2eStrict)
    settingsForm.autoStartRelay.checked = Boolean(status.settings?.autoStartRelay)
  }

  const hermesAuthForm = $('#form-hermes-auth')
  const hasHermesAuth = Boolean(hermes.authConfigured)
  $('#hermes-auth-pill').className = `state-pill ${hasHermesAuth ? 'ok' : 'warn'}`
  $('#hermes-auth-pill').textContent = hasHermesAuth ? `已配置 (${hermes.username})` : '未配置'
  if (hermesAuthForm && document.activeElement?.closest('#form-hermes-auth') !== hermesAuthForm) {
    hermesAuthForm.username.value = hermes.username || 'admin'
  }

  const hasPw = Boolean(status.security?.hasConnectPassword)
  $('#pw-status-pill').className = `state-pill ${hasPw ? 'ok' : 'off'}`
  $('#pw-status-pill').textContent = hasPw ? '已设置' : '未设置'
}

function bindEvents() {
  // Auth tabs
  $$('[data-auth-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.authTab
      $$('[data-auth-tab]').forEach((b) => b.classList.toggle('active', b === btn))
      for (const name of ['login', 'register', 'cookie', 'manual']) {
        $(`#form-${name}`).hidden = name !== target
      }
      setAuthAlert('', '')
    })
  })

  // Nav tabs
  $$('[data-page]').forEach((btn) => {
    btn.addEventListener('click', () => {
      showPage(btn.dataset.page)
    })
  })

  // Login form
  $('#btn-github-login').addEventListener('click', async () => {
    const button = $('#btn-github-login')
    const label = $('#github-login-label')
    const status = $('#github-login-status')
    const form = $('#form-login')
    setAuthAlert('', '')
    button.disabled = true
    label.textContent = '等待 GitHub 授权…'
    status.hidden = false
    setAuthAlert('ok', '已在系统浏览器打开 GitHub 授权页面，请完成授权后返回。')
    try {
      const res = await api('/api/auth/github', {
        method: 'POST',
        body: {
          deviceName: form.deviceName.value.trim(),
          gatewayUrl: form.gatewayUrl.value.trim(),
        },
      })
      forceAuthScreen = false
      renderStatus(res.status)
      showToast('GitHub 登录成功，已启动中继')
    } catch (err) {
      setAuthAlert('error', err.message || 'GitHub 登录失败')
    } finally {
      button.disabled = false
      label.textContent = '使用 GitHub 登录'
      status.hidden = true
      $('#btn-github-cancel').disabled = false
    }
  })

  $('#btn-github-cancel').addEventListener('click', async () => {
    const cancelButton = $('#btn-github-cancel')
    cancelButton.disabled = true
    try {
      await api('/api/auth/github/cancel', { method: 'POST' })
    } catch (err) {
      cancelButton.disabled = false
      showToast(err.message || '取消 GitHub 登录失败')
    }
  })

  $('#form-login').addEventListener('submit', async (e) => {
    e.preventDefault()
    setAuthAlert('', '')
    const btn = e.target.querySelector('button[type="submit"]')
    btn.disabled = true
    try {
      const data = Object.fromEntries(new FormData(e.target).entries())
      const res = await api('/api/auth/login', { method: 'POST', body: data })
      forceAuthScreen = false
      renderStatus(res.status)
      showToast('已登录并启动四端聚合中继')
    } catch (err) {
      setAuthAlert('error', err.message)
    } finally {
      btn.disabled = false
    }
  })

  // Send code
  $('#btn-send-code').addEventListener('click', async () => {
    setAuthAlert('', '')
    const form = $('#form-register')
    const email = form.email.value.trim()
    const gatewayUrl = form.gatewayUrl.value.trim()
    try {
      await api('/api/auth/send-code', { method: 'POST', body: { email, gatewayUrl, purpose: 'register' } })
      setAuthAlert('ok', '验证码已发送，请查收邮箱')
    } catch (err) {
      setAuthAlert('error', err.message)
    }
  })

  // Register
  $('#form-register').addEventListener('submit', async (e) => {
    e.preventDefault()
    setAuthAlert('', '')
    const btn = e.target.querySelector('button[type="submit"]')
    btn.disabled = true
    try {
      const data = Object.fromEntries(new FormData(e.target).entries())
      const res = await api('/api/auth/register', { method: 'POST', body: data })
      forceAuthScreen = false
      renderStatus(res.status)
      showToast('注册成功并已启动中继')
    } catch (err) {
      setAuthAlert('error', err.message)
    } finally {
      btn.disabled = false
    }
  })

  // Cookie import
  $('#form-cookie').addEventListener('submit', async (e) => {
    e.preventDefault()
    setAuthAlert('', '')
    const btn = e.target.querySelector('button[type="submit"]')
    btn.disabled = true
    try {
      const data = Object.fromEntries(new FormData(e.target).entries())
      const res = await api('/api/auth/import-cookie', { method: 'POST', body: data })
      forceAuthScreen = false
      renderStatus(res.status)
      showToast('已导入账号并启动中继')
    } catch (err) {
      setAuthAlert('error', err.message)
    } finally {
      btn.disabled = false
    }
  })

  // Manual self-hosted relay
  $('#form-manual').addEventListener('submit', async (e) => {
    e.preventDefault()
    setAuthAlert('', '')
    const btn = e.target.querySelector('button[type="submit"]')
    btn.disabled = true
    try {
      const data = Object.fromEntries(new FormData(e.target).entries())
      const res = await api('/api/auth/manual', { method: 'POST', body: data })
      forceAuthScreen = false
      renderStatus(res.status)
      showToast('自建中转配置已生效')
    } catch (err) {
      setAuthAlert('error', err.message)
    } finally {
      btn.disabled = false
    }
  })

  // Skip login -> LAN only
  $('#btn-skip-local').addEventListener('click', async () => {
    try {
      const res = await api('/api/relay/start', { method: 'POST' })
      forceAuthScreen = false
      renderStatus(res.status)
      showToast('已以纯局域网代理模式启动')
    } catch (err) {
      setAuthAlert('error', err.message)
    }
  })

  // Relay toggle
  $('#btn-toggle-relay').addEventListener('click', async () => {
    try {
      const path = currentStatus?.running ? '/api/relay/stop' : '/api/relay/start'
      const res = await api(path, { method: 'POST' })
      renderStatus(res.status)
      showToast(res.status.running ? '中继服务已启动' : '中继服务已停止')
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#btn-refresh-probes').addEventListener('click', async () => {
    try {
      const res = await api('/api/probes/refresh', { method: 'POST' })
      renderStatus(res.status)
      showToast('已刷新四端服务探测')
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#btn-vs-start').addEventListener('click', async () => {
    if (virtualScreenStarting) return
    virtualScreenStarting = true
    if (currentStatus) renderStatus(currentStatus)
    showToast('正在启动 BotScreen 虚拟屏…')
    try {
      const res = await api('/api/virtual-screen/start', { method: 'POST' })
      virtualScreenStarting = false
      renderStatus(res.status)
      const vs = res.status.virtualScreen || {}
      showToast(vs.available ? 'BotScreen 虚拟屏已在线' : (vs.error || '虚拟屏暂未就绪，稍后会自动重试'))
    } catch (err) {
      virtualScreenStarting = false
      if (currentStatus) renderStatus(currentStatus)
      showToast(err.message || '启动虚拟屏失败')
    }
  })

  $('#btn-host-toggle').addEventListener('click', async () => {
    if (hostScreenBusy) return
    const current = currentStatus?.hostScreen
    if (!current) return
    hostScreenBusy = true
    if (currentStatus) renderStatus(currentStatus)
    try {
      const res = await api('/api/host-screen/config', {
        method: 'POST',
        body: { enabled: !current.enabled },
      })
      hostScreenBusy = false
      renderStatus(res.status)
      const next = res.status.hostScreen || {}
      if (next.enabled && !next.available) showToast(next.unavailableReason || '主屏幕采集组件尚未就绪')
      else showToast(next.enabled ? '主屏幕共享已开启' : '主屏幕共享已关闭')
    } catch (err) {
      hostScreenBusy = false
      if (currentStatus) renderStatus(currentStatus)
      showToast(err.message || '修改主屏幕共享设置失败')
    }
  })

  // Copy buttons
  $$('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const val = $(`#${btn.dataset.copyTarget}`).textContent.trim()
      if (!val || val === '--' || val.includes('未')) return
      await navigator.clipboard?.writeText(val).catch(() => {})
      showToast('已复制到剪贴板')
    })
  })

  // Settings
  $('#form-settings').addEventListener('submit', async (e) => {
    e.preventDefault()
    const f = e.target
    try {
      const res = await api('/api/settings', {
        method: 'POST',
        body: {
          localPort: Number(f.localPort.value),
          lanPort: Number(f.lanPort.value),
          dshPort: Number(f.dshPort.value),
          dshLog: f.dshLog.value.trim(),
          hermesPort: Number(f.hermesPort.value),
          hermesHome: f.hermesHome.value.trim(),
          lanDirect: f.lanDirect.checked,
          e2eStrict: f.e2eStrict.checked,
          autoStartRelay: f.autoStartRelay.checked,
        },
      })
      renderStatus(res.status)
      showToast('设置已保存')
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#form-hermes-auth').addEventListener('submit', async (e) => {
    e.preventDefault()
    try {
      const f = e.target
      const res = await api('/api/security/hermes-auth', {
        method: 'POST',
        body: {
          username: f.username.value.trim(),
          password: f.password.value,
        },
      })
      f.password.value = ''
      renderStatus(res.status)
      showToast(`Hermes 账号密码已更新 (${res.result.username})`)
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#form-connect-password').addEventListener('submit', async (e) => {
    e.preventDefault()
    try {
      await api('/api/security/password', { method: 'POST', body: { password: e.target.password.value } })
      e.target.password.value = ''
      const s = await api('/api/status')
      renderStatus(s.status)
      showToast('零知识连接密码已更新')
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#btn-clear-password').addEventListener('click', async () => {
    try {
      await api('/api/security/password', { method: 'POST', body: { clear: true } })
      const s = await api('/api/status')
      renderStatus(s.status)
      showToast('已清除连接密码')
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#btn-logout').addEventListener('click', async () => {
    try {
      const res = await api('/api/auth/logout', { method: 'POST' })
      forceAuthScreen = true
      renderStatus(res.status)
      showToast('已退出登录')
    } catch (err) {
      showToast(err.message)
    }
  })

  $('#btn-open-login-switch').addEventListener('click', () => {
    forceAuthScreen = true
    if (currentStatus) renderStatus(currentStatus)
  })

  $('#btn-sync-hosts')?.addEventListener('click', async () => {
    const note = $('#server-hosts-note')
    try {
      const res = await api('/api/account/hosts')
      const hosts = Array.isArray(res.hosts) ? res.hosts : []
      if (note) {
        note.hidden = false
        note.textContent = hosts.length > 0
          ? `远端账号共有 ${hosts.length} 个节点：${hosts.map((h) => `${h.hostId}${h.agentType ? ` [${h.agentType}]` : ''}${h.online ? ' (在线)' : ''}`).join('，')}`
          : '远端账号当前尚未分配任何 remote 节点'
      }
      showToast(`已同步 ${hosts.length} 个远端节点`)
    } catch (err) {
      showToast(err.message || '同步远端节点失败')
    }
  })

  if (window.acdDesktop) {
    $('#btn-onboarding-complete').addEventListener('click', async () => {
      try {
        const info = await window.acdDesktop.completeOnboarding({
          openAtLogin: $('#onboarding-login-item').checked,
        })
        renderDesktopInfo(info)
        showToast('首启设置已保存')
      } catch (err) {
        showToast(err.message || '保存首启设置失败')
      }
    })
    $('#btn-onboarding-login-items').addEventListener('click', () => {
      void window.acdDesktop.openLoginItemsSettings()
    })
    $('#chk-open-at-login').addEventListener('change', async (e) => {
      try {
        const info = await window.acdDesktop.setOpenAtLogin(Boolean(e.target.checked))
        renderDesktopInfo(info)
        showToast(info.openAtLogin ? '已启用登录时自动启动' : '已关闭登录时自动启动')
      } catch (err) {
        e.target.checked = Boolean(desktopInfo?.openAtLogin)
        showToast(err.message || '修改登录项失败')
      }
    })
    $('#btn-desktop-open-data').addEventListener('click', () => {
      void window.acdDesktop.openDataDir()
    })
    $('#btn-desktop-open-login-items').addEventListener('click', () => {
      void window.acdDesktop.openLoginItemsSettings()
    })
    window.acdDesktop.onNavigate((page) => {
      if (!$('#app-view').hidden) showPage(page)
    })
    window.acdDesktop.onStateChanged(() => { void refreshDesktopInfo() })
  }

  // Diagnostics & logs
  $('#btn-run-diag').addEventListener('click', async () => {
    const btn = $('#btn-run-diag')
    btn.disabled = true
    try {
      const res = await api('/api/diagnostics', { method: 'POST' })
      $('#diag-time').textContent = `检查时间 ${formatTime(res.report.checkedAt)}`
      const list = $('#diag-list')
      list.innerHTML = ''
      for (const c of res.report.checks) {
        const row = document.createElement('div')
        row.className = 'diag-row'
        const left = document.createElement('div')
        const title = document.createElement('div')
        title.className = 'diag-title'
        title.textContent = c.name
        const detail = document.createElement('div')
        detail.className = 'diag-detail'
        detail.textContent = c.detail
        left.append(title, detail)
        const badge = document.createElement('span')
        badge.className = `state-pill ${c.ok ? 'ok' : 'warn'}`
        badge.textContent = c.ok ? '正常' : '未就绪'
        row.append(left, badge)
        list.appendChild(row)
      }
    } catch (err) {
      showToast(err.message)
    } finally {
      btn.disabled = false
    }
  })

  $('#log-filter').addEventListener('change', renderLogs)
  $('#btn-copy-logs').addEventListener('click', async () => {
    await navigator.clipboard?.writeText($('#log-output').textContent).catch(() => {})
    showToast('日志已复制')
  })
  $('#btn-clear-logs').addEventListener('click', async () => {
    await api('/api/logs/clear', { method: 'POST' })
    allLogs = []
    renderLogs()
  })
}

async function init() {
  bindEvents()
  void refreshDesktopInfo()
  const initial = await api('/api/status')
  const presets = $('#relay-presets')
  for (const url of initial.relayPresets || []) {
    const opt = document.createElement('option')
    opt.value = url
    presets.appendChild(opt)
  }
  allLogs = initial.logs || []
  renderStatus(initial.status)
  renderLogs()

  const esUrl = queryToken ? `/api/events?token=${encodeURIComponent(queryToken)}` : '/api/events'
  const es = new EventSource(esUrl)
  es.addEventListener('status', (e) => {
    try { renderStatus(JSON.parse(e.data)) } catch {}
  })
  es.addEventListener('log', (e) => {
    try {
      allLogs.push(JSON.parse(e.data))
      if (allLogs.length > 250) allLogs.shift()
      renderLogs()
    } catch {}
  })
}

init().catch((err) => {
  console.error(err)
  $('#overview-subtitle').textContent = `控制台初始化失败：${err.message}`
})
