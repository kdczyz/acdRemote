/**
 * acdRemote 账号认证与设备入驻模块（支持 9 域名容灾 + 私有中转隔离）。
 *
 * 支持：
 *   - 邮箱密码登录并自动注册设备（POST /api/auth/app-login）
 *   - 发送邮箱验证码 / 注册 / 重置密码
 *   - 导入 GitHub/浏览器会话 Cookie 注册设备（POST /api/account/hosts）
 *   - 手动配置自建中转或 Cloudflare Worker（gatewayUrl + hostId + secret）
 *   - 读取/持久化 gateway-identity.json（0o600 原子写入，绝不向前端回传密钥原文）
 */
import os from 'node:os'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fetchWithProxy } from './core/net-policy.mjs'
import { PRIMARY_RELAY_URL, buildRelayCandidateList, isBuiltInRelayUrl } from './core/relay-router.mjs'
import { writeJsonAtomic } from './core/util.mjs'

export const DEFAULT_GATEWAY_URL = PRIMARY_RELAY_URL
export const DEFAULT_APP_LOGIN_KEY = 'quaybot-native-app-2026-9f3a7c1d8e4b6a20'

export function identityFilePath(homeDir) {
  return join(homeDir, 'state', 'gateway-identity.json')
}

export function loadIdentity(homeDir) {
  const file = identityFilePath(homeDir)
  try {
    if (!existsSync(file)) return null
    const parsed = JSON.parse(readFileSync(file, 'utf8'))
    if (parsed && typeof parsed === 'object' && parsed.gatewayUrl && parsed.hostId && parsed.secret) {
      return parsed
    }
  } catch {}
  return null
}

export function saveIdentity(homeDir, identity) {
  const file = identityFilePath(homeDir)
  writeJsonAtomic(file, {
    gatewayUrl: String(identity.gatewayUrl || DEFAULT_GATEWAY_URL).trim().replace(/\/+$/u, ''),
    email: String(identity.email || '').trim(),
    hostId: String(identity.hostId || '').trim(),
    secret: String(identity.secret || '').trim(),
    accountTicketSecret: String(identity.accountTicketSecret || '').trim(),
    deviceName: String(identity.deviceName || os.hostname()).trim(),
    deviceKey: String(identity.deviceKey || defaultDeviceKey(homeDir)).slice(0, 120),
    authKind: String(identity.authKind || 'account'),
    updatedAt: Date.now(),
  })
}

export function clearIdentity(homeDir) {
  const file = identityFilePath(homeDir)
  try {
    if (existsSync(file)) rmSync(file, { force: true })
  } catch {}
}

/** 脱敏后的账号视图（永不暴露 agentSecret / accountTicketSecret）。 */
export function publicIdentityView(identity) {
  if (!identity) {
    return { loggedIn: false, gatewayUrl: DEFAULT_GATEWAY_URL, email: '', hostId: '', deviceName: os.hostname(), authKind: '', hasTicketSecret: false, isOfficialRelay: true }
  }
  const gatewayUrl = String(identity.gatewayUrl || DEFAULT_GATEWAY_URL).trim().replace(/\/+$/u, '')
  return {
    loggedIn: Boolean(identity.hostId && identity.secret),
    gatewayUrl,
    email: String(identity.email || ''),
    hostId: String(identity.hostId || ''),
    deviceName: String(identity.deviceName || os.hostname()),
    authKind: String(identity.authKind || 'account'),
    hasTicketSecret: Boolean(identity.accountTicketSecret),
    isOfficialRelay: isBuiltInRelayUrl(gatewayUrl),
    updatedAt: Number(identity.updatedAt || 0),
  }
}

export function defaultDeviceKey(homeDir) {
  return `acd-remote:${os.hostname()}:${homeDir}`.slice(0, 120)
}

async function postJsonWithFailover(gatewayUrl, path, bodyObj, extraHeaders = {}) {
  const base = String(gatewayUrl || DEFAULT_GATEWAY_URL).trim().replace(/\/+$/u, '')
  const candidates = buildRelayCandidateList(base)
  let lastError = null
  for (let i = 0; i < candidates.length; i += 1) {
    const candidate = candidates[i]
    const url = `${candidate}${path}`
    try {
      const resp = await fetchWithProxy(url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json',
          'user-agent': 'acdRemote',
          ...extraHeaders,
        },
        body: JSON.stringify(bodyObj),
        timeoutMs: 10_000,
      })
      const text = await resp.text()
      let data = {}
      try { data = JSON.parse(text) } catch {}
      if (resp.status >= 502 && i < candidates.length - 1) {
        lastError = new Error(`HTTP ${resp.status} (${candidate})`)
        continue
      }
      return { ok: resp.ok, status: resp.status, data, baseUrl: candidate }
    } catch (err) {
      lastError = err
    }
  }
  throw lastError || new Error('所有中继域名均不可达')
}

function appKeyHeaders(appKey = '') {
  const key = String(appKey || process.env.DSH_APP_LOGIN_KEY || DEFAULT_APP_LOGIN_KEY).trim()
  return key ? { 'x-quaybot-app-key': key } : {}
}

function extractEnrolledIdentity({ homeDir, gatewayUrl, email, deviceName, deviceKey, data, authKind }) {
  const hostId = data.user?.hostId || data.hostId || data.device?.hostId || ''
  const secret = data.user?.agentSecret || data.agentSecret || data.device?.agentSecret || ''
  const accountTicketSecret = data.accountTicketSecret || data.user?.accountTicketSecret || ''
  if (!hostId || !secret) {
    throw new Error('服务端未返回 hostId 或 agentSecret，请确认账号允许登记新设备')
  }
  const identity = {
    gatewayUrl,
    email: data.user?.email || email || '',
    hostId,
    secret,
    accountTicketSecret,
    deviceName: String(deviceName || data.user?.deviceLabel || os.hostname()).trim(),
    deviceKey: String(deviceKey || defaultDeviceKey(homeDir)).slice(0, 120),
    authKind,
    updatedAt: Date.now(),
  }
  saveIdentity(homeDir, identity)
  return identity
}

export async function loginWithPassword({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  email,
  password,
  deviceName = os.hostname(),
  deviceKey = '',
  appKey = '',
} = {}) {
  const cleanEmail = String(email || '').trim()
  const cleanPwd = String(password || '')
  if (!cleanEmail || !cleanPwd) throw new Error('请输入邮箱和密码')
  const effectiveKey = String(deviceKey || defaultDeviceKey(homeDir)).slice(0, 120)
  const label = String(deviceName || os.hostname()).trim()

  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/auth/app-login',
    { email: cleanEmail, password: cleanPwd, registerDevice: true, deviceKey: effectiveKey, deviceLabel: label },
    appKeyHeaders(appKey),
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `登录失败（HTTP ${res.status}）`)
  }
  return extractEnrolledIdentity({
    homeDir,
    gatewayUrl: res.baseUrl,
    email: cleanEmail,
    deviceName: label,
    deviceKey: effectiveKey,
    data: res.data,
    authKind: 'account',
  })
}

export async function sendEmailCode({
  gatewayUrl = DEFAULT_GATEWAY_URL,
  email,
  purpose = 'register',
  appKey = '',
} = {}) {
  const cleanEmail = String(email || '').trim()
  if (!cleanEmail) throw new Error('请输入邮箱地址')
  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/auth/app-send-code',
    { email: cleanEmail, purpose },
    appKeyHeaders(appKey),
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `验证码发送失败（HTTP ${res.status}）`)
  }
  return { ok: true, message: res.data?.message || '验证码已发送' }
}

export async function registerAccount({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  email,
  code,
  password,
  deviceName = os.hostname(),
  deviceKey = '',
  appKey = '',
} = {}) {
  const cleanEmail = String(email || '').trim()
  const cleanCode = String(code || '').trim()
  const cleanPwd = String(password || '')
  if (!cleanEmail || !cleanCode || !cleanPwd) throw new Error('请完整填写邮箱、验证码和密码')
  const effectiveKey = String(deviceKey || defaultDeviceKey(homeDir)).slice(0, 120)
  const label = String(deviceName || os.hostname()).trim()

  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/auth/app-register',
    {
      email: cleanEmail,
      code: cleanCode,
      password: cleanPwd,
      confirmPassword: cleanPwd,
      registerDevice: true,
      deviceKey: effectiveKey,
      deviceLabel: label,
    },
    appKeyHeaders(appKey),
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `注册失败（HTTP ${res.status}）`)
  }
  if (res.data.user?.hostId && res.data.user?.agentSecret) {
    return extractEnrolledIdentity({
      homeDir,
      gatewayUrl: res.baseUrl,
      email: cleanEmail,
      deviceName: label,
      deviceKey: effectiveKey,
      data: res.data,
      authKind: 'account',
    })
  }
  // 注册成功但服务端未直接返回设备凭据时，自动走一次 app-login 登记本机
  return loginWithPassword({ homeDir, gatewayUrl: res.baseUrl, email: cleanEmail, password: cleanPwd, deviceName: label, deviceKey: effectiveKey, appKey })
}

export async function importSessionCookie({
  homeDir,
  gatewayUrl = DEFAULT_GATEWAY_URL,
  cookie,
  deviceName = os.hostname(),
  deviceKey = '',
} = {}) {
  const raw = String(cookie || '').trim()
  if (!raw) throw new Error('请输入 dsh_hub_user 会话 Cookie')
  const cookieHeader = raw.includes('=') ? raw : `dsh_hub_user=${raw}`
  const effectiveKey = String(deviceKey || defaultDeviceKey(homeDir)).slice(0, 120)
  const label = String(deviceName || os.hostname()).trim()

  const res = await postJsonWithFailover(
    gatewayUrl,
    '/api/account/hosts',
    { deviceKey: effectiveKey, deviceLabel: label, deviceName: label },
    { cookie: cookieHeader },
  )
  if (!res.ok || !res.data?.ok) {
    throw new Error(res.data?.message || res.data?.error || `Cookie 登记失败（HTTP ${res.status}）`)
  }
  return extractEnrolledIdentity({
    homeDir,
    gatewayUrl: res.baseUrl,
    email: res.data.user?.email || '',
    deviceName: label,
    deviceKey: effectiveKey,
    data: res.data,
    authKind: 'cookie',
  })
}

export function configureManualRelay({
  homeDir,
  gatewayUrl,
  hostId,
  secret,
  accountTicketSecret = '',
  deviceName = os.hostname(),
} = {}) {
  const cleanUrl = String(gatewayUrl || '').trim().replace(/\/+$/u, '')
  const cleanHostId = String(hostId || '').trim()
  const cleanSecret = String(secret || '').trim()
  if (!cleanUrl || !cleanHostId || !cleanSecret) {
    throw new Error('请完整填写中转 URL、Host ID 和 Agent Secret')
  }
  const identity = {
    gatewayUrl: cleanUrl,
    email: '',
    hostId: cleanHostId,
    secret: cleanSecret,
    accountTicketSecret: String(accountTicketSecret || '').trim(),
    deviceName: String(deviceName || os.hostname()).trim(),
    deviceKey: defaultDeviceKey(homeDir),
    authKind: 'manual',
    updatedAt: Date.now(),
  }
  saveIdentity(homeDir, identity)
  return identity
}

export function ensureHomeDirs(homeDir) {
  mkdirSync(join(homeDir, 'state'), { recursive: true })
  mkdirSync(join(homeDir, 'logs'), { recursive: true })
}
