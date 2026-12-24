const $ = (sel) => document.querySelector(sel)
const $$ = (sel) => [...document.querySelectorAll(sel)]

let currentStatus = null
let allLogs = []
let forceAuthScreen = false
let toastTimer = null

const queryToken = new URLSearchParams(location.search).get('token') || ''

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

function renderStatus(status) {
  currentStatus = status
  const acct = status.account || {}
  const showAuth = forceAuthScreen || (!acct.loggedIn && !status.running)
  $('#auth-view').hidden = !showAuth
  $('#app-view').hidden = showAuth
  $('#auth-platform-info').textContent = `${status.platform} · ${status.nodeVersion}`

  // Sidebar
  const rtState = status.relay?.lanes?.rt || 'stopped'
  const sideDot = $('#side-dot')
  sideDot.className = 'status-dot ' + (
    status.running && (!acct.loggedIn || rtState === 'connected')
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
    status.running && rtState === 'connected'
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
        : rtState === 'connected'
          ? '三端中继已在线'
          : '正在连接中继…'

  $('#hero-fp').textContent = status.security?.fingerprint ? `指纹 ${status.security.fingerprint}` : '指纹待生成'
  $('#hero-e2e-pill').textContent = status.security?.e2eStrict ? 'E2EE 严格零知识' : 'E2EE 标准模式'
  $('#hero-host-id').textContent = acct.hostId || '未绑定账号'
  $('#hero-public-url').textContent = status.relay?.publicEntryUrl || '登录后自动分配'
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
  $('#badge-codex').className = `state-pill ${codex.available ? 'ok' : 'off'}`
  $('#badge-codex').textContent = codex.available ? '就绪' : '未检测到'
  $('#detail-codex').textContent = codex.available
    ? `${codex.daemonReused ? '已复用运行中的桌面 Codex 守护进程，与桌面端实时同步。' : '已检测到 codex CLI，连接时按需接入。'}`
    : '未检测到 codex CLI 或桌面端应用。'
  $('#meta-codex').textContent = codex.available ? codex.transportMode : '绝不强制重启运行中守护进程'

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
  $('#set-host-id').textContent = acct.hostId || '--'
  $('#set-gateway-url').textContent = status.relay?.activeGatewayUrl || acct.gatewayUrl || '--'
  $('#set-home-dir').textContent = status.homeDir || '--'
  $('#set-runtime-env').textContent = `${status.platform} · ${status.nodeVersion}`

  const settingsForm = $('#form-settings')
  if (document.activeElement?.closest('#form-settings') !== settingsForm) {
    settingsForm.localPort.value = status.settings?.localPort ?? 44698
    settingsForm.lanPort.value = status.settings?.lanPort ?? 0
    settingsForm.dshPort.value = status.settings?.dshPort ?? 0
    settingsForm.dshLog.value = status.settings?.dshLog ?? ''
    settingsForm.lanDirect.checked = Boolean(status.settings?.lanDirect)
    settingsForm.e2eStrict.checked = Boolean(status.settings?.e2eStrict)
    settingsForm.autoStartRelay.checked = Boolean(status.settings?.autoStartRelay)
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
      const target = btn.dataset.page
      $$('[data-page]').forEach((b) => b.classList.toggle('active', b === btn))
      for (const name of ['overview', 'settings', 'logs']) {
        $(`#page-${name}`).hidden = name !== target
      }
    })
  })

  // Login form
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
      showToast('已登录并启动三端聚合中继')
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
      showToast('已刷新三端服务探测')
    } catch (err) {
      showToast(err.message)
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
