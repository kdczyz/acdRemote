/**
 * 零依赖 SMTP 客户端（支持 465 隐式 TLS 与 587 STARTTLS + AUTH LOGIN），用于发送邮箱验证码。
 * 仅在服务端运行，所有凭据均通过环境变量注入，绝不落入代码仓库。
 */

import net from 'node:net'
import tls from 'node:tls'
import { readFileSync } from 'node:fs'

function encodeMimeHeader(text) {
  const s = String(text || '')
  if (/^[\x20-\x7e]*$/.test(s)) return s
  return `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`
}

function escapeHtml(text) {
  return String(text || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function base64Lines(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input || ''), 'utf8')
  return buf.toString('base64').replace(/.{1,76}/g, '$&\r\n').trimEnd()
}

let cachedMascot = null
function loadMascotPng() {
  if (cachedMascot !== null) return cachedMascot
  try {
    cachedMascot = readFileSync(new URL('./assets/quay-mascot.png', import.meta.url))
  } catch {
    cachedMascot = Buffer.alloc(0)
  }
  return cachedMascot
}

function normalizeAddress(value, label) {
  const s = String(value || '').trim()
  if (!s || /[\r\n<>]/.test(s) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) {
    throw new Error(`invalid_${label}`)
  }
  return s
}

/**
 * 发送一封纯文本/HTML 混合邮件。
 * secure: true = 465 隐式 TLS；false = 587/25 明文连接后强制 STARTTLS 升级。
 * 未显式指定 secure 时，端口 465 走隐式 TLS，其余端口走 STARTTLS。
 */
export function sendSmtpMail({
  host = 'smtp.gmail.com',
  port = 465,
  secure = null,
  user,
  pass,
  from = '',
  fromName = 'Quay',
  tlsServerName = '',
  to,
  subject,
  text,
  html,
  inlineImages = [],
  timeoutMs = 30_000,
}) {
  if (!user || !pass) {
    return Promise.reject(new Error('smtp_not_configured'))
  }
  let cleanUser
  let cleanFrom
  let cleanTo
  try {
    cleanUser = String(user).trim()
    if (!cleanUser || /[\r\n]/.test(cleanUser)) throw new Error('invalid_smtp_user')
    cleanFrom = normalizeAddress(from || cleanUser, 'from')
    cleanTo = normalizeAddress(to, 'recipient')
  } catch (err) {
    return Promise.reject(err)
  }
  const cleanPass = String(pass).replace(/\s+/g, '')
  const portNum = Number(port) || 465
  const useImplicitTls = secure === null || secure === undefined ? portNum === 465 : Boolean(secure)
  const tlsName = String(tlsServerName || host || '').trim() || host
  const timeout = Math.max(1_000, Number(timeoutMs) || 30_000)

  return new Promise((resolve, reject) => {
    let settled = false
    let socket = null
    let rawSocket = null
    let buf = ''
    let waiter = null
    let detachCurrent = () => {}

    const finish = (err, info) => {
      if (settled) return
      settled = true
      try { socket?.destroy() } catch {}
      try { if (rawSocket && rawSocket !== socket) rawSocket.destroy() } catch {}
      if (err) reject(err)
      else resolve(info)
    }

    const timer = setTimeout(() => {
      finish(new Error('smtp_timeout'))
    }, timeout)
    timer.unref?.()

    const clearAndFinish = (err, info) => {
      clearTimeout(timer)
      finish(err, info)
    }

    const readResponse = () => new Promise((res, rej) => {
      const tryParse = () => {
        const lines = buf.split('\r\n')
        // 最后一段可能不完整，留在 buf
        const tail = lines.pop()
        const complete = []
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]
          complete.push(line)
          // 多行响应以 "NNN-" 开头，结束行以 "NNN " 开头
          const m = line.match(/^(\d{3})([ -])(.*)$/)
          if (m && m[2] === ' ') {
            const remaining = lines.slice(i + 1)
            buf = [...remaining, tail].join('\r\n')
            const code = Number(m[1])
            const message = complete.join('\n')
            res({ code, message })
            return true
          }
        }
        return false
      }
      if (tryParse()) return
      waiter = { tryParse, reject: rej }
    })

    const sendCmd = async (line, expectedCodes) => {
      socket.write(`${line}\r\n`)
      const resp = await readResponse()
      if (!expectedCodes.includes(resp.code)) {
        throw new Error(`smtp_error_${resp.code}: ${resp.message}`)
      }
      return resp
    }

    const attach = (sock) => {
      const onData = (chunk) => {
        buf += chunk.toString('utf8')
        if (waiter) {
          const w = waiter
          if (w.tryParse()) waiter = null
        }
      }
      const onError = (err) => {
        if (waiter) {
          const w = waiter
          waiter = null
          w.reject(err)
        }
        clearAndFinish(err)
      }
      const onClose = () => {
        if (!settled) {
          const err = new Error('smtp_connection_closed')
          if (waiter) {
            const w = waiter
            waiter = null
            w.reject(err)
          }
          clearAndFinish(err)
        }
      }
      sock.on('data', onData)
      sock.on('error', onError)
      sock.on('close', onClose)
      detachCurrent = () => {
        sock.removeListener('data', onData)
        sock.removeListener('error', onError)
        sock.removeListener('close', onClose)
      }
    }

    const runSession = async () => {
      try {
        const greet = await readResponse()
        if (greet.code !== 220) {
          throw new Error(`smtp_greet_${greet.code}: ${greet.message}`)
        }
        const ehlo1 = await sendCmd('EHLO dsh-gateway-hub', [250])
        if (!useImplicitTls) {
          if (!/\bSTARTTLS\b/i.test(ehlo1.message)) {
            throw new Error('smtp_starttls_unavailable')
          }
          await sendCmd('STARTTLS', [220])
          // 剥离明文 socket 上的监听，交给 TLS 层接管
          detachCurrent()
          buf = ''
          waiter = null
          socket = tls.connect({
            socket: rawSocket,
            servername: tlsName,
            rejectUnauthorized: true,
          })
          attach(socket)
          await new Promise((res, rej) => {
            socket.once('secureConnect', res)
            socket.once('error', rej)
          })
          await sendCmd('EHLO dsh-gateway-hub', [250])
        }
        await sendCmd('AUTH LOGIN', [334])
        await sendCmd(Buffer.from(cleanUser, 'utf8').toString('base64'), [334])
        await sendCmd(Buffer.from(cleanPass, 'utf8').toString('base64'), [235])
        await sendCmd(`MAIL FROM:<${cleanFrom}>`, [250])
        await sendCmd(`RCPT TO:<${cleanTo}>`, [250, 251])
        await sendCmd('DATA', [354])

        const boundary = `----=_QUAY_MAIL_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`
        const altBoundary = `${boundary}_alt`
        const dateStr = new Date().toUTCString()
        const msgId = `<${Date.now()}.${Math.random().toString(36).slice(2, 10)}@${host}>`
        const fromHeader = `${encodeMimeHeader(fromName)} <${cleanFrom}>`
        const subjectHeader = encodeMimeHeader(subject)

        const headers = [
          `From: ${fromHeader}`,
          `To: <${cleanTo}>`,
          `Subject: ${subjectHeader}`,
          `Date: ${dateStr}`,
          `Message-ID: ${msgId}`,
          'MIME-Version: 1.0',
        ]
        const altLines = [
          `--${altBoundary}`,
          'Content-Type: text/plain; charset=UTF-8',
          'Content-Transfer-Encoding: base64',
          '',
          base64Lines(text),
          '',
          `--${altBoundary}`,
          'Content-Type: text/html; charset=UTF-8',
          'Content-Transfer-Encoding: base64',
          '',
          base64Lines(html || text),
          '',
          `--${altBoundary}--`,
        ]
        const images = Array.isArray(inlineImages) ? inlineImages.filter((img) => img && img.content && img.cid) : []
        let rawLines
        if (images.length === 0) {
          rawLines = [
            ...headers,
            `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
            '',
            ...altLines,
            '',
          ]
        } else {
          rawLines = [
            ...headers,
            `Content-Type: multipart/related; boundary="${boundary}"; type="multipart/alternative"`,
            '',
            `--${boundary}`,
            `Content-Type: multipart/alternative; boundary="${altBoundary}"`,
            '',
            ...altLines,
            '',
          ]
          for (const img of images) {
            const filename = String(img.filename || 'image').replace(/[\r\n"<>]/g, '')
            const contentType = String(img.contentType || 'application/octet-stream').replace(/[\r\n]/g, '')
            const cid = String(img.cid).replace(/[\r\n<>]/g, '')
            rawLines.push(
              `--${boundary}`,
              `Content-Type: ${contentType}; name="${filename}"`,
              'Content-Transfer-Encoding: base64',
              `Content-ID: <${cid}>`,
              `Content-Disposition: inline; filename="${filename}"`,
              '',
              base64Lines(img.content),
              '',
            )
          }
          rawLines.push(`--${boundary}--`, '')
        }
        // SMTP dot-stuffing + CRLF 结束符
        const bodyData = `${rawLines.join('\r\n').replace(/\r\n\./g, '\r\n..')}\r\n.`
        const dataResp = await sendCmd(bodyData, [250])
        try { await sendCmd('QUIT', [221, 250]) } catch {}
        clearAndFinish(null, { accepted: true, response: dataResp.message })
      } catch (err) {
        clearAndFinish(err)
      }
    }

    if (useImplicitTls) {
      socket = tls.connect({
        host,
        port: portNum,
        servername: tlsName,
        rejectUnauthorized: true,
      })
      attach(socket)
      socket.once('secureConnect', () => { runSession() })
    } else {
      rawSocket = net.connect({ host, port: portNum })
      socket = rawSocket
      attach(socket)
      socket.once('connect', () => { runSession() })
    }
  })
}

/** 渲染注册或找回密码的 6 位邮箱验证码邮件。 */
export function renderVerificationEmail({ code, purpose = 'register', publicUrl = '' }) {
  const isReset = purpose === 'reset'
  const actionLabel = isReset ? '找回密码' : '账号注册'
  const subject = `[Quay] ${actionLabel}验证码：${code}`
  const hostNote = publicUrl ? `服务地址：${publicUrl}\n` : ''
  const text = [
    `您好，您正在 QuayRemote 进行${actionLabel}操作。`,
    '',
    `您的 6 位邮箱验证码为：${code}`,
    '验证码 10 分钟内有效，请勿向他人泄露。',
    '',
    hostNote + '如非本人操作，请忽略此邮件。',
  ].join('\n')

  const mascot = loadMascotPng()
  const mascotHtml = mascot.length > 0
    ? `<img src="cid:quay-mascot" width="132" height="119" alt="Quay" style="display:block;border:0;outline:none;text-decoration:none;width:132px;max-width:132px;height:auto;margin:0 auto;">`
    : ''
  const html = `
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="supported-color-schemes" content="light">
  <title>Quay 验证码</title>
</head>
<body style="margin:0;padding:0;background:#f4f7fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;color:#1f2937;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#f4f7fb;">您的 QuayRemote 验证码是 ${escapeHtml(code)}，10 分钟内有效。</div>
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f4f7fb;">
    <tr>
      <td align="center" style="padding:32px 16px;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;">
          <tr>
            <td align="center" style="padding:8px 0 20px;">
              ${mascotHtml}
              <div style="margin-top:10px;font-size:26px;line-height:1.2;font-weight:700;letter-spacing:-0.02em;color:#0f172a;">Quay</div>
              <div style="margin-top:6px;font-size:13px;line-height:1.5;color:#64748b;">QuayRemote 账号安全验证</div>
            </td>
          </tr>
          <tr>
            <td style="background:#ffffff;border:1px solid #e5ecf6;border-radius:20px;padding:32px 30px;box-shadow:0 10px 30px rgba(15,23,42,0.05);">
              <div style="font-size:20px;line-height:1.4;font-weight:700;color:#0f172a;margin:0 0 10px;">${escapeHtml(actionLabel)}验证码</div>
              <p style="margin:0 0 22px;font-size:14px;line-height:1.75;color:#475569;">您好！请在页面中输入以下 6 位数字验证码，完成${escapeHtml(actionLabel)}：</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr>
                  <td align="center" style="padding:20px 12px;background:#eef5ff;border:1px dashed #9fc4ff;border-radius:14px;">
                    <span style="font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:34px;line-height:1.1;font-weight:700;letter-spacing:0.28em;color:#0b57d0;padding-left:0.28em;">${escapeHtml(code)}</span>
                  </td>
                </tr>
              </table>
              <p style="margin:20px 0 0;font-size:13px;line-height:1.7;color:#64748b;">验证码 <strong style="color:#0f172a;">10 分钟</strong> 内有效，仅可使用一次。请勿向他人泄露。</p>
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-top:22px;">
                <tr>
                  <td style="padding-top:18px;border-top:1px solid #eef2f7;font-size:12px;line-height:1.7;color:#94a3b8;">如非本人操作，请忽略此邮件。</td>
                </tr>
              </table>
            </td>
          </tr>
          ${publicUrl ? `<tr>
            <td align="center" style="padding:18px 12px 0;font-size:12px;line-height:1.6;color:#94a3b8;">
              服务地址：<a href="${escapeHtml(publicUrl)}" style="color:#3b82f6;text-decoration:none;">${escapeHtml(publicUrl)}</a>
            </td>
          </tr>` : ''}
          <tr>
            <td align="center" style="padding:14px 12px 0;font-size:11px;line-height:1.6;color:#b0bac9;">QuayRemote · 账号安全验证邮件</td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`.trim()

  return { subject, text, html, mascot }
}

/** 发送注册或找回密码的 6 位邮箱验证码。 */
export async function sendVerificationEmail(smtpConfig, { to, code, purpose = 'register', publicUrl = '' }) {
  const { subject, text, html, mascot } = renderVerificationEmail({ code, purpose, publicUrl })
  return sendSmtpMail({
    ...smtpConfig,
    to,
    subject,
    text,
    html,
    inlineImages: mascot.length > 0
      ? [{ cid: 'quay-mascot', filename: 'quay-mascot.png', contentType: 'image/png', content: mascot }]
      : [],
  })
}
