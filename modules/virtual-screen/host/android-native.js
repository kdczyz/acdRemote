/**
 * Android Track A1 — Native Offscreen BotScreen Host detection & diagnostics.
 *
 * When DSH runs inside QuayBot's on-device PRoot Ubuntu environment, QuayBot hosts a
 * lightweight, zero-permission BotScreen API v4 gateway inside the Android app process
 * (private VirtualDisplay + Presentation + WebView + native libwebp DSH1 encoder) and
 * injects `BOTSCREEN_PLATFORM=android-native` + `BOTSCREEN_GATEWAY=http://127.0.0.1:<port>`
 * + `BOTSCREEN_ADMIN_TOKEN=<token>` + `BOTSCREEN_AUTO_START=0`.
 *
 * This module lets `ScreenBridge` and `doctor` recognize that backend as a first-class
 * platform alongside Linux Xvfb, macOS MicroVM, and Windows WSL2 without attempting
 * `apt-get` or Python venv provisioning inside PRoot.
 */
import os from 'node:os'

export const ANDROID_NATIVE_BACKEND = 'android-native'

const ANDROID_PLATFORM_VALUES = new Set(['android-native', 'android', 'quaybot-android'])
const LOCAL_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]'])

function isLoopbackUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false
  try {
    const parsed = new URL(rawUrl)
    return LOCAL_HOSTS.has(parsed.hostname.toLowerCase())
  } catch {
    return false
  }
}

export function detectAndroidNativeSupport({
  env = process.env,
  gatewayUrl = '',
  arch = os.arch(),
} = {}) {
  const rawPlatform = String(env?.BOTSCREEN_PLATFORM || '').trim().toLowerCase()
  const rawAppFlag = String(env?.QUAYBOT_ANDROID_APP || '').trim().toLowerCase()
  const explicit = ANDROID_PLATFORM_VALUES.has(rawPlatform) || rawAppFlag === '1' || rawAppFlag === 'true'
  const effectiveGateway = String(gatewayUrl || env?.BOTSCREEN_GATEWAY || '').trim()
  const hasQuayBridge = Boolean(String(env?.QUAYBOT_DEVICE_BRIDGE_URL || '').trim())
  const inferred = !explicit && hasQuayBridge && (isLoopbackUrl(effectiveGateway) || rawPlatform === '')
  const isAndroidNative = explicit || inferred

  if (!isAndroidNative) {
    return {
      isAndroidNative: false,
      supported: false,
      status: 'not-android',
      backend: '',
      platform: os.platform(),
      arch,
      gatewayUrl: effectiveGateway,
      canOneClickSetup: false,
      reason: '',
      fixHint: '',
    }
  }

  const hasGateway = effectiveGateway !== ''
  const supported = hasGateway
  return {
    isAndroidNative: true,
    supported,
    status: supported ? 'ready' : 'missing-gateway',
    backend: ANDROID_NATIVE_BACKEND,
    platform: 'android',
    arch,
    gatewayUrl: effectiveGateway,
    canOneClickSetup: false,
    reason: supported ? '' : '未检测到 QuayBot 注入的本机原生虚拟屏网关地址（BOTSCREEN_GATEWAY）',
    fixHint: supported ? '' : '请在 QuayBot 中重启「本机 DSH」服务以自动拉起 Android 原生虚拟屏宿主',
  }
}

export function isAndroidAppRuntime(env = process.env) {
  return detectAndroidNativeSupport({ env }).isAndroidNative
}

export function buildAndroidNativeDiagnostics(info = {}, { gatewayAvailable = null, error = '' } = {}) {
  return {
    backend: ANDROID_NATIVE_BACKEND,
    platform: 'android',
    arch: info.arch || os.arch(),
    supported: Boolean(info.supported),
    status: info.status || (info.supported ? 'ready' : 'missing-gateway'),
    gatewayUrl: info.gatewayUrl || '',
    gatewayAvailable,
    canOneClickSetup: false,
    reason: error || info.reason || '',
    fixHint: info.fixHint || '',
  }
}
