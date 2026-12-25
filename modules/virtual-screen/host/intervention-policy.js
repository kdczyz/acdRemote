/**
 * Human-intervention & browser-takeover governance policy for Bot Mode.
 *
 * Enforces the 6 core automation-first boundaries at runtime:
 *  1. Self-solve first — browsers must attempt CAPTCHAs & human-verification
 *     challenges autonomously without interrupting the user mid-solve; escalate
 *     only after exhausting viable paths or when the site explicitly blocks
 *     automation.
 *  2. Interactive-chat-only takeover — only tasks initiated directly by the
 *     user in a conversation (`chat` / `room` / `command`) may request takeover
 *     and resume in place once control is returned.
 *  3. Never hand over the browser from unattended/external jobs — scheduled
 *     routines, background/proactive jobs, webhooks, services, agent relays,
 *     and web-app-initiated tasks may NEVER request takeover; they must report
 *     "needs your attention" instead.
 *  4. Takeover !== authorization — returning control never implies approval to
 *     purchase, disclose sensitive data, or retry an operation with an unknown
 *     outcome. Those MUST go through explicit one-shot confirmation cards.
 *  5. Exclusive human control during takeover — Bot and human must never drive
 *     or open a browser concurrently; while the human holds control, the Bot
 *     steps completely aside across L2 (CLI/MCP browsers), L3 (BotScreen), and
 *     vault injection.
 *  6. Unsupported personal auth factors go straight to the human — passkeys,
 *     biometrics, hardware keys, QR scans, and personal MFA/2FA factors bypass
 *     self-solve retry gates (while still obeying rules 2, 3, and 4).
 */

export const MIN_SELF_SOLVE_ATTEMPTS = 2
export const MIN_REASON_LENGTH = 8
export const MIN_TRIED_LENGTH = 8

/** Task sources initiated directly by the human inside a conversation. */
export const INTERACTIVE_CHAT_SOURCES = new Set([
  'chat',
  'room',
  'room_chat',
  'command',
  'user',
  'dm',
])

/** Task sources that are strictly prohibited from requesting browser takeover. */
export const NON_TAKEOVER_SOURCES = new Set([
  'routine',
  'cron',
  'schedule',
  'scheduled',
  'background',
  'proactive',
  'auto',
  'daemon',
  'reflection',
  'webapp',
  'web_app',
  'external_app',
  'app',
  'embed',
  'webhook',
  'service',
  'agent',
  'api_external',
])

/** Categories that must NEVER be resolved via takeover — require explicit confirmation cards. */
export const CONFIRMATION_CARD_CATEGORIES = new Set([
  'payment',
  'purchase',
  'confirm',
  'disclosure',
  'ambiguous_retry',
  'irreversible',
])

/** Personal login factors that the Bot cannot satisfy on the user's behalf. */
export const HUMAN_ONLY_AUTH_CATEGORIES = new Set([
  'passkey',
  'mfa',
  'biometric',
  'qr_login',
  'hardware_key',
  'sms_otp',
])

/** Categories where the browser must attempt self-solving before escalating. */
export const SELF_SOLVE_CATEGORIES = new Set([
  'captcha',
  'challenge',
  'manual',
  'login',
  'automation_blocked',
])

/** Human-readable Chinese reason badges displayed beside every takeover card. */
export const TAKEOVER_REASON_LABELS = Object.freeze({
  passkey: 'Passkey / 本机密钥验证',
  hardware_key: '硬件安全密钥验证',
  mfa: '二次验证 (MFA / 2FA)',
  sms_otp: '短信 / 手机验证码',
  biometric: '生物识别验证',
  qr_login: '扫码登录',
  automation_blocked: '网站拦截自动化',
  captcha: '验证码自解未通过',
  challenge: '人机挑战自解未通过',
  login: '登录验证受阻',
  manual: '页面交互受阻',
  human_takeover: '屏幕正由你接管中',
})

const VAGUE_REASON_RE = /^(?:需要(?:你|人工)?(?:接管|介入|帮助|处理|协助|操作|看一下|登录|验证)(?:一下)?|请(?:你)?(?:接管|介入|帮助|处理|协助|操作|登录|验证)(?:一下)?|卡住了|失败了|登录失败|操作失败|无法继续|need help|please take over|human help needed|login failed|stuck|blocked)[。！!.\s]*$/i

export function isVagueTakeoverReason(reason) {
  const text = String(reason ?? '').trim()
  if (text.length < MIN_REASON_LENGTH) return true
  return VAGUE_REASON_RE.test(text)
}

export function getTakeoverReasonLabel(category, lane = '') {
  const cat = String(category ?? '').trim().toLowerCase()
  if (TAKEOVER_REASON_LABELS[cat]) return TAKEOVER_REASON_LABELS[cat]
  if (lane === 'human_only_auth') return '本人身份认证'
  if (lane === 'automation_blocked') return TAKEOVER_REASON_LABELS.automation_blocked
  if (lane === 'human_takeover') return TAKEOVER_REASON_LABELS.human_takeover
  return TAKEOVER_REASON_LABELS.manual
}

const ACTION_NAME_ZH = Object.freeze({
  screenshot: '查看当前画面',
  windows: '检查窗口状态',
  click: '点击页面元素',
  type: '输入文本',
  key: '发送快捷键',
  scroll: '滚动页面',
  drag: '拖拽操作',
  open_app: '打开应用/网页',
})

export function describeAgentActionZh(action) {
  const key = String(action ?? '').trim().toLowerCase()
  return ACTION_NAME_ZH[key] || '操作虚拟屏'
}

/**
 * Build structured, user-facing takeover card fields so BOTH Web UI (side badge +
 * structured rows) and companion mobile/desktop Apps (which may render `reason`
 * directly) clearly state WHY takeover is requested, WHAT the user should do,
 * and WHAT the Bot already tried.
 */
export function formatTakeoverCard({
  category = 'manual',
  lane = '',
  reason = '',
  actionRequired = '',
  tried = '',
  failedAction = '',
} = {}) {
  const normalizedCategory = String(category ?? 'manual').trim().toLowerCase() || 'manual'
  const reasonLabel = getTakeoverReasonLabel(normalizedCategory, lane)

  let reasonSummary = String(reason ?? '').trim()
  let nextAction = String(actionRequired ?? '').trim()
  const triedSummary = String(tried ?? '').trim()

  if (normalizedCategory === 'human_takeover') {
    const actionZh = describeAgentActionZh(failedAction)
    // Never leak low-level gateway 423 debug hints (e.g. "人类接管期间连截图都拒绝...") as the card reason.
    const looksLikeLowLevel423 = !reasonSummary
      || /423|Locked|连截图都拒绝|fail-closed|Human in control/i.test(reasonSummary)
    if (looksLikeLowLevel423) {
      reasonSummary = `当前虚拟屏正处于你的人工接管状态，Bot 在执行「${actionZh}」时已自动让开并暂停等待。`
    }
    if (!nextAction) {
      nextAction = '完成手动操作后点击「已完成交还」，Bot 将重新观察画面并从原地继续。'
    }
  } else {
    if (!reasonSummary) {
      reasonSummary = `遇到「${reasonLabel}」，无法完全自动通过。`
    }
    if (!nextAction) {
      if (normalizedCategory === 'passkey' || normalizedCategory === 'hardware_key') {
        nextAction = '请接管屏幕并完成本机 Passkey / 硬件密钥验证后点击「已完成交还」。'
      } else if (normalizedCategory === 'mfa' || normalizedCategory === 'sms_otp') {
        nextAction = '请接管屏幕完成二次验证 / 输入个人验证码后点击「已完成交还」。'
      } else if (normalizedCategory === 'qr_login') {
        nextAction = '请接管屏幕扫码完成登录后点击「已完成交还」。'
      } else if (normalizedCategory === 'biometric') {
        nextAction = '请接管屏幕完成本人生物识别验证后点击「已完成交还」。'
      } else if (normalizedCategory === 'automation_blocked') {
        nextAction = '请接管屏幕手动通过网站的反自动化拦截页后点击「已完成交还」。'
      } else if (normalizedCategory === 'captcha' || normalizedCategory === 'challenge') {
        nextAction = '请接管屏幕手动完成当前的验证码/人机挑战后点击「已完成交还」。'
      } else {
        nextAction = '请接管屏幕完成当前卡点步骤后点击「已完成交还」。'
      }
    }
  }

  const lines = [`【接管原因：${reasonLabel}】${reasonSummary}`]
  if (nextAction) lines.push(`需要你：${nextAction}`)
  if (triedSummary) lines.push(`Bot 已尝试：${triedSummary}`)

  return {
    category: normalizedCategory,
    reasonLabel,
    reasonSummary,
    actionRequired: nextAction,
    tried: triedSummary,
    displayReason: lines.join('\n'),
  }
}

const CONFIRMATION_REASON_RE = /(购买|下单|付款|支付|结账|转账|扣费|订阅扣款|消费确认|披露|公开提交|对外发送|泄露|发送隐私|发送敏感|结果未知|不确定是否成功|重复提交|重复扣款|重发确认|purchase|checkout|pay(?:ment)?|charge|billing|transfer money|disclos(?:e|ure)|share sensitive|unknown outcome|ambiguous retry|irreversible authorization)/i
const HUMAN_ONLY_AUTH_REASON_RE = /(passkey|webauthn|fido2?|yubikey|硬件密钥|安全密钥|生物识别|指纹|面容|face\s?id|touch\s?id|扫码|二维码登录|qr\s?code|二次验证|两步验证|双重验证|2fa|mfa|totp|authenticator|动态口令|短信验证码|手机验证码|语音验证码|sms\s?(?:code|otp)|push\s?(?:approval|verify)|本人验证|刷脸|人脸识别)/i
const AUTOMATION_BLOCKED_REASON_RE = /(封锁自动化|禁止自动化|拦截自动化|检测到自动化|反爬|waf|access denied|bot detected|automated access|automation blocked|unsupported browser|forbidden\s*403|403\s*forbidden|cloudfront|datadome|perimeterx|akamai|incapsula|imperva)/i
const PLAIN_PASSWORD_LOGIN_RE = /(输入密码|填写密码|账号密码|用户名密码|enter password|fill password|username and password)/i
const CAPTCHA_CHALLENGE_QUESTION_RE = /(验证码|滑块|拼图|人机验证|人机挑战|图形验证|点选验证|captcha|turnstile|recaptcha|hcaptcha|arkose|funcaptcha|geetest|极验|human verification|bot challenge)/i

const SCREEN_MUTATING_TOOLS = new Set([
  'screen_click',
  'screen_type',
  'screen_key',
  'screen_scroll',
  'screen_drag',
  'screen_open_app',
])

const ALL_SCREEN_TOOLS = new Set([
  ...SCREEN_MUTATING_TOOLS,
  'screen_screenshot',
  'screen_windows',
  'screen_request_help',
])

const BROWSER_SHELL_CMD_RE = /(?:^|[\s;&|`($])(?:agent-browser|playwright|puppeteer|google-chrome(?:-stable)?|chromium(?:-browser)?|firefox(?:-esr)?|msedge|safari|webkit|selenium|webdriver|xdotool|wmctrl|xclip|xsel|xte|ydotool|cua-driver|DISPLAY=:\d+)\b/i
const BROWSER_SHELL_INTERACT_RE = /\b(?:agent-browser|playwright|puppeteer|selenium|xdotool|cua-driver)\b/i
const BROWSER_TOOL_NAME_RE = /(?:^|_)(?:browser|playwright|puppeteer|selenium|chrome|chromium|firefox|webdriver|cdp)(?:$|_)/i
const CUA_TOOL_NAME_RE = /^mcp__cua-driver(?:-mcp)?__/i
const NATIVE_CUA_TOOL_NAMES = new Set([
  'computer_apps',
  'computer_state',
  'computer_press',
  'computer_set_value',
  'computer_use',
  'computer_browser',
  'computer_guide',
  'computer_check_permissions',
])
const CUA_OBSERVE_TOOLS = new Set([
  'apps',
  'get_guide',
  'computer_apps',
  'computer_state',
  'computer_guide',
  'computer_check_permissions',
  'list_apps',
  'list_windows',
  'get_window_state',
  'get_desktop_state',
  'check_permissions',
  'describe',
])

const cuaLeafTool = (toolName) => {
  const parts = String(toolName ?? '').trim().toLowerCase().split('__')
  return parts[parts.length - 1] || ''
}

export function isCuaComputerUseToolCall(toolName) {
  const name = String(toolName ?? '').trim()
  return CUA_TOOL_NAME_RE.test(name) || NATIVE_CUA_TOOL_NAMES.has(name)
}

const isCuaObservationToolCall = (toolName, args) => {
  if (!isCuaComputerUseToolCall(toolName)) return false
  const leaf = cuaLeafTool(toolName)
  if (CUA_OBSERVE_TOOLS.has(leaf) || leaf === 'computer_apps' || leaf === 'computer_guide' || leaf === 'computer_state' || leaf === 'computer_check_permissions') return true
  if (leaf === 'computer' || leaf === 'computer_use') {
    const actions = args && typeof args === 'object' ? args.actions : undefined
    return !Array.isArray(actions) || actions.length === 0
  }
  if (leaf === 'browser' || leaf === 'computer_browser') {
    if (!args || typeof args !== 'object') return true
    return !args.steps && !args.click && !args.type && !args.action
  }
  return false
}

export function normalizeTaskSource(source) {
  const raw = String(source ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  if (raw === '') return 'unknown'
  if (raw === 'user_chat' || raw === 'chat_ui') return 'chat'
  if (raw === 'group' || raw === 'group_chat') return 'room'
  if (raw === 'webapp' || raw === 'web_application') return 'webapp'
  return raw
}

/**
 * Determine whether a task with the given source & session kind is permitted to
 * request live browser takeover (Rules 2 & 3). Fail-closed for unknown sources.
 */
export function isTakeoverAllowedForSource(source, { kind = '' } = {}) {
  if (String(kind || '').trim().toLowerCase() === 'routine') return false
  const normalized = normalizeTaskSource(source)
  if (NON_TAKEOVER_SOURCES.has(normalized)) return false
  return INTERACTIVE_CHAT_SOURCES.has(normalized)
}

/**
 * Classify a help request into one of four governance lanes:
 *   - `confirmation_card`  (Rule 4: takeover !== authorization)
 *   - `human_only_auth`    (Rule 6: unsupported passkey / personal MFA / QR / biometric)
 *   - `automation_blocked` (Rule 1 exception: site explicitly blocks automation)
 *   - `self_solve_first`   (Rule 1: CAPTCHA / human challenge / regular UI blocker)
 */
export function classifyHelpRequest({ category = 'manual', reason = '', tried = '', automationBlocked = false } = {}) {
  const cat = String(category ?? 'manual').trim().toLowerCase() || 'manual'
  const reasonText = String(reason ?? '').trim()
  const triedText = String(tried ?? '').trim()
  const combined = `${reasonText}\n${triedText}`.trim()

  if (CONFIRMATION_CARD_CATEGORIES.has(cat)) {
    return { lane: 'confirmation_card', normalizedCategory: cat }
  }
  if (
    (cat === 'manual' || cat === 'login')
    && CONFIRMATION_REASON_RE.test(reasonText)
    && !HUMAN_ONLY_AUTH_REASON_RE.test(reasonText)
    && !CAPTCHA_CHALLENGE_QUESTION_RE.test(reasonText)
  ) {
    return { lane: 'confirmation_card', normalizedCategory: 'confirm' }
  }

  if (HUMAN_ONLY_AUTH_CATEGORIES.has(cat)) {
    return { lane: 'human_only_auth', normalizedCategory: cat }
  }
  if (cat === 'login' && HUMAN_ONLY_AUTH_REASON_RE.test(reasonText)) {
    return { lane: 'human_only_auth', normalizedCategory: 'mfa' }
  }
  if (cat === 'manual' && HUMAN_ONLY_AUTH_REASON_RE.test(reasonText) && !CAPTCHA_CHALLENGE_QUESTION_RE.test(reasonText)) {
    return { lane: 'human_only_auth', normalizedCategory: 'mfa' }
  }

  if (cat === 'automation_blocked' || automationBlocked === true) {
    return { lane: 'automation_blocked', normalizedCategory: 'automation_blocked' }
  }
  if (AUTOMATION_BLOCKED_REASON_RE.test(combined) && triedText.length >= MIN_TRIED_LENGTH) {
    return { lane: 'automation_blocked', normalizedCategory: 'automation_blocked' }
  }

  return {
    lane: 'self_solve_first',
    normalizedCategory: SELF_SOLVE_CATEGORIES.has(cat) ? cat : 'manual',
    plainPasswordHint: cat === 'login' && PLAIN_PASSWORD_LOGIN_RE.test(reasonText),
  }
}

export function buildPostTakeoverNotice() {
  return (
    '控制权已交回，任务可从原地继续。'
    + '请先观察当前最新画面确认阻塞已解除。'
    + '重要边界（接管 ≠ 授权）：交回控制权绝不等于批准购买/付款、对外披露敏感信息、或重试结果未知的操作；'
    + '凡涉及这些操作，必须另行通过 `request_action_confirmation` 发起一次性确认卡片。'
  )
}

function sourceLabelZh(source) {
  const s = normalizeTaskSource(source)
  if (s === 'routine' || s === 'cron' || s === 'schedule' || s === 'scheduled') return '定时任务'
  if (s === 'webapp' || s === 'web_app' || s === 'external_app' || s === 'app' || s === 'embed') return '网页应用发起的任务'
  if (s === 'webhook') return 'Webhook 触发任务'
  if (s === 'background' || s === 'proactive' || s === 'auto' || s === 'daemon' || s === 'reflection') return '后台主动任务'
  if (s === 'service') return '后台服务任务'
  if (s === 'agent') return 'Bot 协作/后台任务'
  return `非对话来源任务(${s})`
}

/**
 * Evaluate a `screen_request_help` invocation against all 6 governance rules.
 */
export function evaluateTakeoverRequest({
  category = 'manual',
  reason = '',
  tried = '',
  automationBlocked = false,
  source = 'unknown',
  sessionKind = 'primary',
  takeoverAllowed = undefined,
  selfSolveAttempts = 0,
  minSelfSolveAttempts = MIN_SELF_SOLVE_ATTEMPTS,
} = {}) {
  const reasonText = String(reason ?? '').trim()
  const triedText = String(tried ?? '').trim()
  const normalizedSource = normalizeTaskSource(source)

  if (reasonText.length < MIN_REASON_LENGTH) {
    return {
      allowed: false,
      code: 'reason_too_short',
      message: '请写清具体因为什么原因请求接管（例如站点名称 + 触发了哪种验证/拦截，至少 8 个字符），切勿泛泛请求接管。',
    }
  }

  if (isVagueTakeoverReason(reasonText)) {
    return {
      allowed: false,
      code: 'reason_too_vague',
      message:
        '接管原因过于笼统，用户无法一眼看懂为什么需要接管。'
        + '请在 `reason` 中写明具体站点/页面和阻塞原因（例如「iCloud 登录页要求本机 Passkey 验证」或「某站点 Cloudflare Turnstile 连续自解失败」），'
        + '并在 `action_required` 中写明需要用户完成哪一步。',
    }
  }

  const classified = classifyHelpRequest({
    category,
    reason: reasonText,
    tried: triedText,
    automationBlocked,
  })

  // Rule 4: Takeover !== authorization. Always reject authorization requests via screen takeover.
  if (classified.lane === 'confirmation_card') {
    return {
      allowed: false,
      code: 'authorization_requires_card',
      lane: classified.lane,
      normalizedCategory: classified.normalizedCategory,
      fallback: 'request_action_confirmation',
      message:
        '禁止通过屏幕接管替代授权确认（规则 4：接管 ≠ 授权）。'
        + '购买/付款、对外披露敏感信息、或重试结果未知的操作，必须调用 `request_action_confirmation` 发送一次性确认卡片由用户明确批准。',
    }
  }

  // Rules 2 & 3: Only user-initiated conversation tasks may request takeover.
  const canTakeover = typeof takeoverAllowed === 'boolean'
    ? (takeoverAllowed && String(sessionKind || '').toLowerCase() !== 'routine')
    : isTakeoverAllowedForSource(normalizedSource, { kind: sessionKind })

  if (!canTakeover) {
    const label = sourceLabelZh(sessionKind === 'routine' ? 'routine' : normalizedSource)
    return {
      allowed: false,
      code: 'takeover_not_allowed',
      lane: classified.lane,
      normalizedCategory: classified.normalizedCategory,
      source: normalizedSource,
      fallback: 'report_needs_attention',
      message:
        `${label}严禁申请人工接管（规则 2 & 3：只有用户在对话里亲自发起的任务才能把浏览器递给用户）。`
        + '请不要继续等待接管，也不要把浏览器交给用户；请直接结束阻塞步骤，在任务结果或通知中清晰回报「需要你处理」的具体原因、当前页面位置与建议处理方式。',
    }
  }

  // Rule 6: Unsupported personal login factors go straight to the user without self-solve retry gates.
  if (classified.lane === 'human_only_auth') {
    return {
      allowed: true,
      lane: 'human_only_auth',
      normalizedCategory: classified.normalizedCategory,
      source: normalizedSource,
      notice: '该登录因素（如不支持的 Passkey、生物识别、扫码或个人二次验证）规则上需要用户本人完成，已直接发起接管请求。',
    }
  }

  // Rule 1 exception: Site explicitly blocks automation (must still describe observed evidence).
  if (classified.lane === 'automation_blocked') {
    if (reasonText.length < 10 && triedText.length < MIN_TRIED_LENGTH) {
      return {
        allowed: false,
        code: 'automation_block_evidence_required',
        lane: classified.lane,
        normalizedCategory: classified.normalizedCategory,
        message: '声称网站封锁自动化时，必须写明观察到的具体封禁提示或错误现象（如 WAF 403 / 反爬拦截页 / 自动化检测提示）。',
      }
    }
    return {
      allowed: true,
      lane: 'automation_blocked',
      normalizedCategory: 'automation_blocked',
      source: normalizedSource,
    }
  }

  // Plain password logins should use the encrypted password vault first instead of screen takeover.
  if (classified.plainPasswordHint && selfSolveAttempts < minSelfSolveAttempts) {
    return {
      allowed: false,
      code: 'vault_preferred',
      lane: 'self_solve_first',
      normalizedCategory: 'login',
      fallback: 'vault_status',
      message:
        '常规账号密码登录请先走密码箱流程（`vault_status` → `vault_fill` 或 `vault_card_create`），'
        + '无需直接申请屏幕接管；只有在遇到不支持的 Passkey / 二次验证 / 扫码或多次尝试失败时才升级接管。',
    }
  }

  // Rule 1: Self-solve first for CAPTCHAs, human challenges, and regular UI blockers.
  const attempts = Math.max(0, Number(selfSolveAttempts) || 0)
  const required = Math.max(1, Number(minSelfSolveAttempts) || MIN_SELF_SOLVE_ATTEMPTS)
  if (triedText.length < MIN_TRIED_LENGTH || attempts < required) {
    return {
      allowed: false,
      code: 'self_solve_required',
      lane: 'self_solve_first',
      normalizedCategory: classified.normalizedCategory,
      attemptsObserved: attempts,
      minAttemptsRequired: required,
      fallback: 'self_solve',
      message:
        `必须先自行尝试解决（规则 1：验证码与人机挑战由浏览器先自己解，解题期间不得插话打扰用户）。`
        + `当前本轮仅观测到 ${attempts}/${required} 次有效自解交互尝试`
        + (triedText.length < MIN_TRIED_LENGTH ? '，且缺少 `tried` 字段说明已尝试的路线' : '')
        + '。请先在 L2（agent-browser）或 L3（screen_click / screen_drag / screen_type 等）实际尝试解题、刷新验证码或切换路线；'
        + '只有在至少完成 2 次有效尝试且路线彻底走不通，或明确观测到网站封锁自动化（`automation_blocked: true`）后，才允许再次申请接管。',
    }
  }

  return {
    allowed: true,
    lane: 'self_solve_exhausted',
    normalizedCategory: classified.normalizedCategory,
    source: normalizedSource,
    attemptsObserved: attempts,
  }
}

function extractShellCommandText(args) {
  if (!args || typeof args !== 'object') return ''
  for (const key of ['command', 'cmd', 'script', 'input', 'CommandLine']) {
    if (typeof args[key] === 'string' && args[key].trim() !== '') return args[key]
  }
  return ''
}

/**
 * True if the tool call drives a browser or virtual desktop (used by Rule 5 to
 * block ALL concurrent Bot browser/GUI activity while the human holds control).
 */
export function isBrowserOrScreenToolCall(toolName, args) {
  const name = String(toolName ?? '').trim().toLowerCase()
  if (name === '') return false
  if (ALL_SCREEN_TOOLS.has(name) || name === 'vault_fill') return true
  if (isCuaComputerUseToolCall(name)) return true
  if (BROWSER_TOOL_NAME_RE.test(name)) return true
  if (name === 'bash' || name === 'shell' || name === 'exec' || name === 'run_command') {
    const cmd = extractShellCommandText(args)
    return cmd !== '' && BROWSER_SHELL_CMD_RE.test(cmd)
  }
  return false
}

/**
 * True if the tool call represents an actual autonomous interaction attempt
 * (clicking, dragging, typing, pressing keys, or driving agent-browser/Playwright),
 * as opposed to passive observation (`screen_screenshot` / `screen_windows`).
 */
export function isSelfSolveAttemptToolCall(toolName, args) {
  const name = String(toolName ?? '').trim().toLowerCase()
  if (SCREEN_MUTATING_TOOLS.has(name)) return true
  if (isCuaComputerUseToolCall(name)) return !isCuaObservationToolCall(name, args)
  if (BROWSER_TOOL_NAME_RE.test(name) && !name.includes('screenshot') && !name.includes('status')) return true
  if (name === 'bash' || name === 'shell' || name === 'exec' || name === 'run_command') {
    const cmd = extractShellCommandText(args)
    if (!cmd || !BROWSER_SHELL_INTERACT_RE.test(cmd)) return false
    // Pure read-only status/version checks do not count as solving attempts.
    if (/^\s*agent-browser\s+(--version|version|help|skills|list)\b/i.test(cmd)) return false
    return true
  }
  return false
}

/**
 * True when an `ask_user_question` prompt tries to interrupt the user about a
 * CAPTCHA or human-verification challenge while the browser should solve it first.
 */
export function isCaptchaOrChallengeQuestion(questions) {
  if (!Array.isArray(questions) || questions.length === 0) return false
  for (const q of questions) {
    if (!q || typeof q !== 'object') continue
    const blob = [
      q.header,
      q.question,
      q.detail,
      ...(Array.isArray(q.options) ? q.options.map(o => `${o?.label || ''} ${o?.description || ''}`) : []),
    ].filter(Boolean).join('\n')
    if (CAPTCHA_CHALLENGE_QUESTION_RE.test(blob)) {
      // Allow genuine personal MFA / passkey questions if they don't ask about solving captcha
      if (HUMAN_ONLY_AUTH_REASON_RE.test(blob) && !/(验证码|滑块|拼图|captcha|turnstile|recaptcha|hcaptcha|人机)/i.test(blob)) {
        continue
      }
      return true
    }
  }
  return false
}

/**
 * Runtime state tracker shared across Dispatcher, ScreenBridge, and index.js tool guards.
 *
 * Tracks:
 *  - Active Turn context per Session (source, takeoverAllowed, selfSolveAttempts, browserActive)
 *  - Exclusive Human Control lock per Bot (Rule 5)
 */
export class InterventionTracker {
  #turns = new Map() // sessionId -> turnState
  #humanControl = new Map() // botId -> { state, reason, helpId, since }
  #turnSeq = 0

  beginTurn({
    sessionId,
    botId = '',
    roomId = '',
    source = 'chat',
    kind = 'primary',
    routineId = '',
    runId = '',
    takeoverAllowed = undefined,
  } = {}) {
    if (!sessionId) return null
    const turnId = `turn_${++this.#turnSeq}`
    const normalizedSource = normalizeTaskSource(source)
    const allowed = typeof takeoverAllowed === 'boolean'
      ? (takeoverAllowed && String(kind || '').toLowerCase() !== 'routine')
      : isTakeoverAllowedForSource(normalizedSource, { kind })
    const state = {
      turnId,
      sessionId,
      botId,
      roomId: roomId || '',
      source: normalizedSource,
      kind: kind || 'primary',
      routineId: routineId || '',
      runId: runId || '',
      takeoverAllowed: allowed,
      selfSolveAttempts: 0,
      browserActive: false,
      lastBrowserToolAt: 0,
      startedAt: Date.now(),
    }
    this.#turns.set(sessionId, state)
    return state
  }

  endTurn(sessionId, turnId = '') {
    if (!sessionId) return
    const cur = this.#turns.get(sessionId)
    if (!cur) return
    if (turnId && cur.turnId !== turnId) return
    this.#turns.delete(sessionId)
  }

  getActiveTurn(sessionId) {
    if (!sessionId) return null
    return this.#turns.get(sessionId) ?? null
  }

  recordToolAttempt(sessionId, toolName, args) {
    if (!sessionId) return null
    const turn = this.#turns.get(sessionId)
    if (!turn) return null
    if (isBrowserOrScreenToolCall(toolName, args)) {
      turn.browserActive = true
      turn.lastBrowserToolAt = Date.now()
    }
    if (isSelfSolveAttemptToolCall(toolName, args)) {
      turn.selfSolveAttempts += 1
    }
    return turn
  }

  markHumanControl(botId, { state = 'HUMAN_TAKEOVER', reason = '', helpId = '' } = {}) {
    if (!botId) return
    const existing = this.#humanControl.get(botId)
    this.#humanControl.set(botId, {
      state,
      reason: reason || existing?.reason || '',
      helpId: helpId || existing?.helpId || '',
      since: existing?.since || Date.now(),
    })
  }

  clearHumanControl(botId) {
    if (!botId) return
    this.#humanControl.delete(botId)
  }

  getHumanControl(botId) {
    if (!botId) return null
    return this.#humanControl.get(botId) ?? null
  }

  isHumanControlling(botId) {
    if (!botId) return false
    return this.#humanControl.has(botId)
  }

  clear() {
    this.#turns.clear()
    this.#humanControl.clear()
  }
}
