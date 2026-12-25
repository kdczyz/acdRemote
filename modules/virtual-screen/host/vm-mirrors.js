/**
 * Dual-channel mirror resolver & resumable artifact downloader for managed local MicroVMs
 * (macOS Apple Virtualization.framework `vm-v1` & Windows WSL2 `wsl-v1`).
 *
 * Features:
 * - Built-in China domestic mirrors (`region: 'cn'`) + International GitHub Releases (`region: 'global'`)
 * - Custom / enterprise mirror overrides (`BOTSCREEN_VM_MIRROR_URL`, `BOTSCREEN_VM_CN_MIRROR_URL`, `BOTSCREEN_VM_GLOBAL_MIRROR_URL`)
 * - Parallel latency probing (`HEAD` / `Range: bytes=0-0`) with automatic region bias & failover
 * - HTTP Range resumable downloads (`.part`), stall watchdog, SHA-256 integrity verification, Windows-safe atomic rename
 */
import { createHash } from 'node:crypto'
import { createReadStream, createWriteStream, existsSync, mkdirSync, renameSync, rmSync, statSync } from 'node:fs'
import { dirname } from 'node:path'

export const DEFAULT_VM_REPO = 'kdczyz/dsh-quay-bot'
export const DEFAULT_VM_RELEASE_TAG = 'vm-v1'
export const DEFAULT_WSL_RELEASE_TAG = 'wsl-v1'

export const DEFAULT_ARTIFACTS = {
  runner_universal: {
    filename: 'dsh-botvm-darwin-universal.tar.gz',
    sha256: '',
    size: 0,
  },
  image_arm64: {
    filename: 'botscreen-vm-linux-arm64.tar.gz',
    sha256: '',
    size: 0,
  },
  image_amd64: {
    filename: 'botscreen-vm-linux-amd64.tar.gz',
    sha256: '',
    size: 0,
  },
}

export const DEFAULT_WSL_ARTIFACTS = {
  wsl_amd64: {
    filename: 'botscreen-wsl-linux-amd64.tar.gz',
    sha256: '',
    size: 0,
  },
  wsl_arm64: {
    filename: 'botscreen-wsl-linux-arm64.tar.gz',
    sha256: '',
    size: 0,
  },
}

function splitUrlList(raw) {
  return String(raw || '')
    .split(/[\s,]+/)
    .map(item => item.trim().replace(/\/+$/, ''))
    .filter(item => /^https?:\/\//i.test(item))
}

function safeReplaceFile(srcPath, destPath) {
  try {
    renameSync(srcPath, destPath)
  } catch (error) {
    if (process.platform === 'win32' && (error?.code === 'EPERM' || error?.code === 'EEXIST')) {
      try { rmSync(destPath, { force: true }) } catch { /* ignore */ }
      renameSync(srcPath, destPath)
      return
    }
    throw error
  }
}

export function detectPreferredRegion(env = process.env) {
  const explicit = String(env.BOTSCREEN_VM_MIRROR_REGION || 'auto').trim().toLowerCase()
  if (explicit === 'cn' || explicit === 'global') return explicit
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''
    if (/^Asia\/(Shanghai|Chongqing|Harbin|Urumqi|Beijing|Macau|Hong_Kong)$/i.test(tz)) {
      return 'cn'
    }
  } catch { /* ignore */ }
  const locale = String(env.LC_ALL || env.LANG || '').toLowerCase()
  if (locale.startsWith('zh_cn') || locale.startsWith('zh-hans')) return 'cn'
  return 'global'
}

/**
 * Build the ordered list of mirror channels (custom + CN domestic + Global international).
 */
export function buildMirrorChannels({
  repo = process.env.BOTSCREEN_VM_RELEASE_REPO || DEFAULT_VM_REPO,
  releaseTag = process.env.BOTSCREEN_VM_RELEASE_TAG || DEFAULT_VM_RELEASE_TAG,
  env = process.env,
  channels: explicitChannels = null,
} = {}) {
  if (Array.isArray(explicitChannels) && explicitChannels.length > 0) {
    return explicitChannels.map((ch, idx) => ({
      name: String(ch.name || `mirror-${idx + 1}`),
      region: String(ch.region || 'custom'),
      baseUrl: String(ch.baseUrl || '').replace(/\/+$/, ''),
      priority: Number.isFinite(ch.priority) ? ch.priority : idx,
    })).filter(ch => /^https?:\/\//i.test(ch.baseUrl))
  }

  const ghBase = `https://github.com/${repo}/releases/download/${releaseTag}`
  const out = []
  const seen = new Set()
  const push = (name, region, baseUrl, priority) => {
    const clean = String(baseUrl || '').trim().replace(/\/+$/, '')
    if (!clean || !/^https?:\/\//i.test(clean) || seen.has(clean)) return
    seen.add(clean)
    out.push({ name, region, baseUrl: clean, priority })
  }

  // 1. User / Enterprise override (highest priority)
  splitUrlList(env.BOTSCREEN_VM_MIRROR_URL).forEach((url, i) => {
    push(`custom-${i + 1}`, 'custom', url, i)
  })

  // 2. Domestic China channels (custom CN CDN + built-in GitHub release accelerators)
  splitUrlList(env.BOTSCREEN_VM_CN_MIRROR_URL).forEach((url, i) => {
    push(`cn-custom-${i + 1}`, 'cn', url, 10 + i)
  })
  push('cn-gh-proxy-org', 'cn', `https://gh-proxy.org/${ghBase}`, 19)
  push('cn-ghfast', 'cn', `https://ghfast.top/${ghBase}`, 20)
  push('cn-ghproxy', 'cn', `https://gh-proxy.com/${ghBase}`, 21)
  push('cn-ghproxy-net', 'cn', `https://ghproxy.net/${ghBase}`, 22)

  // 3. International channels (custom Global CDN + official GitHub Releases)
  splitUrlList(env.BOTSCREEN_VM_GLOBAL_MIRROR_URL).forEach((url, i) => {
    push(`global-custom-${i + 1}`, 'global', url, 30 + i)
  })
  push('global-github', 'global', ghBase, 40)

  return out
}

export function artifactUrl(channel, filename) {
  const cleanFile = String(filename || '').replace(/^\/+/, '')
  return `${channel.baseUrl}/${cleanFile}`
}

async function probeSingleChannel(channel, probeFile, { timeoutMs = 3500, fetchImpl = fetch } = {}) {
  const url = artifactUrl(channel, probeFile)
  const started = Date.now()
  try {
    let res = await fetchImpl(url, {
      method: 'HEAD',
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (res.status === 405 || res.status === 501) {
      res = await fetchImpl(url, {
        method: 'GET',
        headers: { Range: 'bytes=0-0' },
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      })
      try { await res.body?.cancel?.() } catch { /* ignore */ }
    }
    const ok = res.ok || res.status === 206
    return {
      ...channel,
      reachable: ok,
      status: res.status,
      rttMs: Date.now() - started,
    }
  } catch (error) {
    return {
      ...channel,
      reachable: false,
      status: 0,
      rttMs: Infinity,
      error: error instanceof Error ? error.message : String(error),
    }
  }
}

/**
 * Rank mirrors by reachability, latency, and region preference while preserving
 * all remaining mirrors at the tail for automatic failover.
 */
export async function rankMirrorChannels(channels, {
  probeFile = 'manifest.json',
  regionPref = 'auto',
  timeoutMs = 3500,
  skipProbe = false,
  fetchImpl = fetch,
  env = process.env,
} = {}) {
  const preferred = regionPref === 'auto' ? detectPreferredRegion(env) : regionPref
  const custom = channels.filter(c => c.region === 'custom')
  const nonCustom = channels.filter(c => c.region !== 'custom')

  const staticOrder = (list) => [...list].sort((a, b) => {
    const aMatch = a.region === preferred ? 0 : 1
    const bMatch = b.region === preferred ? 0 : 1
    if (aMatch !== bMatch) return aMatch - bMatch
    return (a.priority ?? 99) - (b.priority ?? 99)
  })

  if (skipProbe || nonCustom.length <= 1) {
    return [...custom, ...staticOrder(nonCustom)]
  }

  const probed = await Promise.all(
    nonCustom.map(ch => probeSingleChannel(ch, probeFile, { timeoutMs, fetchImpl })),
  )

  const reachable = probed
    .filter(ch => ch.reachable)
    .sort((a, b) => {
      // Slight 80ms home-region bonus so domestic mirrors win ties in China.
      const scoreA = a.rttMs - (a.region === preferred ? 80 : 0)
      const scoreB = b.rttMs - (b.region === preferred ? 80 : 0)
      return scoreA - scoreB
    })
  const unreachable = staticOrder(probed.filter(ch => !ch.reachable))

  return [...custom, ...reachable, ...unreachable]
}

/**
 * Convert ranked mirror probe entries into a clean JSON-safe speed-test summary for UI / API display.
 */
export function summarizeMirrorProbe(rankedChannels = []) {
  const list = Array.isArray(rankedChannels) ? rankedChannels : []
  let pickedSelected = false
  return list.map((ch) => {
    const reachable = Boolean(ch?.reachable)
    const latencyMs = reachable && Number.isFinite(ch?.rttMs) ? Math.max(1, Math.round(ch.rttMs)) : null
    const selected = reachable && !pickedSelected
    if (selected) pickedSelected = true
    return {
      id: String(ch?.id || ch?.name || ''),
      name: String(ch?.name || ''),
      region: String(ch?.region || 'global'),
      baseUrl: String(ch?.baseUrl || ''),
      reachable,
      latencyMs,
      status: Number.isFinite(ch?.status) ? ch.status : 0,
      error: ch?.error ? String(ch.error) : '',
      selected,
    }
  })
}

/**
 * Probe all configured mirror channels in parallel and return ranked latency diagnostics.
 */
export async function probeMirrors({
  repo = process.env.BOTSCREEN_VM_RELEASE_REPO || DEFAULT_VM_REPO,
  releaseTag = process.env.BOTSCREEN_VM_RELEASE_TAG || DEFAULT_VM_RELEASE_TAG,
  probeFile = 'manifest.json',
  regionPref = 'auto',
  timeoutMs = 3500,
  channels = null,
  fetchImpl = fetch,
  env = process.env,
} = {}) {
  const built = buildMirrorChannels({ repo, releaseTag, env, channels })
  const preferredRegion = regionPref === 'auto' ? detectPreferredRegion(env) : regionPref
  const ranked = await rankMirrorChannels(built, {
    probeFile,
    regionPref: preferredRegion,
    timeoutMs,
    skipProbe: false,
    fetchImpl,
    env,
  })
  const mirrors = summarizeMirrorProbe(ranked)
  const fastest = mirrors.find(m => m.reachable) || null
  return {
    releaseTag,
    preferredRegion,
    testedAt: new Date().toISOString(),
    fastest,
    mirrors,
  }
}

/**
 * Fetch `manifest.json` from the first working mirror channel.
 * Falls back to built-in default artifact filenames if manifest is absent.
 */
export async function fetchVmManifest({
  channels,
  timeoutMs = 8000,
  fetchImpl = fetch,
  logger = null,
  defaultArtifacts = DEFAULT_ARTIFACTS,
  defaultReleaseTag = DEFAULT_VM_RELEASE_TAG,
  logPrefix = 'vm',
} = {}) {
  const list = Array.isArray(channels) ? channels : buildMirrorChannels({ releaseTag: defaultReleaseTag })
  for (const ch of list) {
    const url = artifactUrl(ch, 'manifest.json')
    try {
      const res = await fetchImpl(url, {
        method: 'GET',
        redirect: 'follow',
        signal: AbortSignal.timeout(timeoutMs),
      })
      if (!res.ok) continue
      const parsed = await res.json()
      if (parsed && typeof parsed === 'object' && parsed.artifacts) {
        return {
          manifest: parsed,
          mirror: ch,
          fromRemote: true,
        }
      }
    } catch (error) {
      logger?.debug?.(`${logPrefix}: manifest probe failed on ${ch.name}: ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  return {
    manifest: {
      schemaVersion: 1,
      releaseTag: defaultReleaseTag,
      repo: process.env.BOTSCREEN_VM_RELEASE_REPO || DEFAULT_VM_REPO,
      artifacts: defaultArtifacts,
    },
    mirror: list[0] || null,
    fromRemote: false,
  }
}

export async function sha256File(filePath) {
  return new Promise((resolveHash, rejectHash) => {
    const hash = createHash('sha256')
    const stream = createReadStream(filePath)
    stream.on('data', chunk => hash.update(chunk))
    stream.on('error', rejectHash)
    stream.on('end', () => resolveHash(hash.digest('hex')))
  })
}

async function downloadFromSingleChannel({
  channel,
  filename,
  destPath,
  expectedSha256 = '',
  expectedSize = 0,
  stallTimeoutMs = 20_000,
  connectTimeoutMs = 15_000,
  fetchImpl = fetch,
  onProgress = null,
  attempt = 1,
}) {
  mkdirSync(dirname(destPath), { recursive: true })
  const partPath = `${destPath}.part`
  let existingBytes = 0
  if (existsSync(partPath)) {
    try {
      existingBytes = statSync(partPath).size
      if (expectedSize > 0 && existingBytes > expectedSize) {
        rmSync(partPath, { force: true })
        existingBytes = 0
      }
    } catch {
      existingBytes = 0
    }
  }

  const url = artifactUrl(channel, filename)
  const controller = new AbortController()
  const headers = {}
  if (existingBytes > 0) {
    headers.Range = `bytes=${existingBytes}-`
  }

  let connectTimer = setTimeout(() => controller.abort(new Error(`Connect timeout (${connectTimeoutMs}ms)`)), connectTimeoutMs)
  let res
  try {
    res = await fetchImpl(url, {
      method: 'GET',
      headers,
      redirect: 'follow',
      signal: controller.signal,
    })
  } finally {
    clearTimeout(connectTimer)
  }

  // Handle 416 Range Not Satisfiable (already fully downloaded in .part)
  if (res.status === 416 && existingBytes > 0) {
    if (expectedSha256) {
      const actual = await sha256File(partPath)
      if (actual.toLowerCase() === expectedSha256.toLowerCase()) {
        safeReplaceFile(partPath, destPath)
        return { path: destPath, bytes: existingBytes, sha256: actual, mirror: channel, resumed: true }
      }
      rmSync(partPath, { force: true })
      throw new Error(`SHA-256 mismatch on resumed file (${channel.name})`)
    }
    safeReplaceFile(partPath, destPath)
    return { path: destPath, bytes: existingBytes, sha256: '', mirror: channel, resumed: true }
  }

  const err = new Error(`HTTP ${res.status} from ${channel.name} (${url})`)
  err.status = res.status
  if (!res.ok && res.status !== 206) {
    throw err
  }

  const isResume = res.status === 206 && existingBytes > 0
  const startOffset = isResume ? existingBytes : 0
  const contentLength = Number(res.headers.get('content-length') || 0)
  const totalBytes = isResume
    ? (contentLength > 0 ? startOffset + contentLength : expectedSize)
    : (contentLength > 0 ? contentLength : expectedSize)

  if (!isResume && existingBytes > 0) {
    rmSync(partPath, { force: true })
  }

  const writer = createWriteStream(partPath, { flags: isResume ? 'a' : 'w' })
  const reader = res.body?.getReader?.()
  if (!reader) {
    writer.close()
    throw new Error(`Empty response body from ${channel.name}`)
  }

  let downloadedBytes = startOffset
  const startedAt = Date.now()
  let lastProgressAt = 0

  const emitProgress = (force = false) => {
    if (typeof onProgress !== 'function') return
    const now = Date.now()
    if (!force && now - lastProgressAt < 200) return
    lastProgressAt = now
    const elapsedSec = Math.max(0.05, (now - startedAt) / 1000)
    const speedBps = Math.round((downloadedBytes - startOffset) / elapsedSec)
    const percent = totalBytes > 0
      ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 1000) / 10)
      : null
    const etaSec = (speedBps > 0 && totalBytes > downloadedBytes)
      ? Math.max(1, Math.ceil((totalBytes - downloadedBytes) / speedBps))
      : null
    onProgress({
      phase: 'downloading',
      artifact: filename,
      mirrorName: channel.name,
      mirrorRegion: channel.region,
      mirrorLatencyMs: Number.isFinite(channel.rttMs) ? Math.max(1, Math.round(channel.rttMs)) : null,
      downloadedBytes,
      totalBytes,
      percent,
      speedBps,
      etaSec,
      attempt,
    })
  }

  emitProgress(true)

  let stallTimer = null
  const resetStall = () => {
    if (stallTimer) clearTimeout(stallTimer)
    stallTimer = setTimeout(() => {
      controller.abort(new Error(`Download stalled for ${stallTimeoutMs}ms on ${channel.name}`))
    }, stallTimeoutMs)
  }

  try {
    resetStall()
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      resetStall()
      if (value && value.byteLength > 0) {
        const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength)
        if (!writer.write(chunk)) {
          await new Promise((resolveDrain, rejectDrain) => {
            const onDrain = () => {
              writer.off('error', onError)
              resolveDrain()
            }
            const onError = (err) => {
              writer.off('drain', onDrain)
              rejectDrain(err)
            }
            writer.once('drain', onDrain)
            writer.once('error', onError)
          })
        }
        downloadedBytes += chunk.byteLength
        emitProgress(false)
      }
    }
    if (stallTimer) clearTimeout(stallTimer)
    await new Promise((resolveEnd, rejectEnd) => {
      writer.end()
      writer.once('finish', resolveEnd)
      writer.once('error', rejectEnd)
    })
  } catch (err) {
    if (stallTimer) clearTimeout(stallTimer)
    try { writer.destroy() } catch { /* ignore */ }
    try { await reader.cancel() } catch { /* ignore */ }
    throw err
  }

  emitProgress(true)

  let actualSha256 = ''
  if (expectedSha256) {
    if (typeof onProgress === 'function') {
      onProgress({
        phase: 'verifying',
        artifact: filename,
        mirrorName: channel.name,
        mirrorRegion: channel.region,
        downloadedBytes,
        totalBytes: totalBytes || downloadedBytes,
        percent: 100,
        speedBps: 0,
        attempt,
      })
    }
    actualSha256 = await sha256File(partPath)
    if (actualSha256.toLowerCase() !== expectedSha256.toLowerCase()) {
      rmSync(partPath, { force: true })
      throw new Error(
        `SHA-256 mismatch for ${filename} from ${channel.name}: expected ${expectedSha256.slice(0, 12)}, got ${actualSha256.slice(0, 12)}`,
      )
    }
  }

  safeReplaceFile(partPath, destPath)
  return {
    path: destPath,
    bytes: downloadedBytes,
    sha256: actualSha256,
    mirror: channel,
    resumed: isResume,
  }
}

function extractGitHubReleaseTarget(channels = []) {
  for (const ch of channels) {
    const base = String(ch?.baseUrl || '')
    const m = /https?:\/\/github\.com\/([^/\s]+\/[^/\s]+)\/releases\/download\/([^/\s]+)/i.exec(base)
    if (m) return { repo: m[1], releaseTag: m[2] }
  }
  return null
}

/**
 * When a configured GitHub release tag returns HTTP 404 across all channels (for example
 * when assets were published under a newer tag or not yet uploaded), query the GitHub
 * Releases API to auto-discover any published release containing `filename`.
 */
export async function discoverGitHubReleaseChannels({
  repo = DEFAULT_VM_REPO,
  excludeTag = '',
  filename = '',
  timeoutMs = 6000,
  fetchImpl = fetch,
  env = process.env,
  logger = null,
  logPrefix = 'vm',
} = {}) {
  if (!repo || !filename) return { found: false, tag: '', channels: [] }
  const apiUrl = `https://api.github.com/repos/${repo}/releases?per_page=25`
  try {
    const res = await fetchImpl(apiUrl, {
      method: 'GET',
      headers: { accept: 'application/vnd.github+json', 'user-agent': 'dsh-quay-bot' },
      redirect: 'follow',
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (!res.ok) return { found: false, tag: '', channels: [] }
    const releases = await res.json().catch(() => null)
    if (!Array.isArray(releases)) return { found: false, tag: '', channels: [] }
    for (const rel of releases) {
      if (!rel || rel.draft) continue
      const tag = String(rel.tag_name || '').trim()
      if (!tag || tag === excludeTag) continue
      const assets = Array.isArray(rel.assets) ? rel.assets : []
      if (assets.some(a => a && a.name === filename)) {
        logger?.info?.(`${logPrefix}: auto-discovered ${filename} in GitHub Release ${repo}@${tag}`)
        const channels = buildMirrorChannels({ repo, releaseTag: tag, env })
        return { found: true, tag, channels }
      }
    }
    return { found: false, tag: '', channels: [], checkedReleases: releases.length }
  } catch (error) {
    logger?.debug?.(`${logPrefix}: GitHub release auto-discovery skipped: ${error instanceof Error ? error.message : String(error)}`)
    return { found: false, tag: '', channels: [] }
  }
}

/**
 * Download an artifact by walking ranked domestic (CN) + international (Global) mirrors
 * with automatic failover, resumable partial transfers, and SHA-256 verification.
 */
export async function downloadArtifactWithMirrors({
  channels,
  filename,
  destPath,
  expectedSha256 = '',
  expectedSize = 0,
  stallTimeoutMs = 20_000,
  connectTimeoutMs = 15_000,
  fetchImpl = fetch,
  onProgress = null,
  logger = null,
  logPrefix = 'vm',
  allowReleaseDiscovery = true,
}) {
  const list = Array.isArray(channels) && channels.length > 0 ? channels : buildMirrorChannels()
  const errors = []
  let saw404 = 0
  let sawNon404 = 0

  const tryList = async (channelList, attemptOffset = 0) => {
    for (let idx = 0; idx < channelList.length; idx += 1) {
      const channel = channelList[idx]
      try {
        logger?.info?.(`${logPrefix}: downloading ${filename} via ${channel.name} (${channel.region})`)
        return await downloadFromSingleChannel({
          channel,
          filename,
          destPath,
          expectedSha256,
          expectedSize,
          stallTimeoutMs,
          connectTimeoutMs,
          fetchImpl,
          onProgress,
          attempt: attemptOffset + idx + 1,
        })
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error)
        if (error?.status === 404 || /\bHTTP 404\b/.test(msg)) saw404 += 1
        else sawNon404 += 1
        errors.push(`${channel.name}: ${msg}`)
        logger?.warn?.(`${logPrefix}: mirror ${channel.name} failed for ${filename} (${msg}), trying next channel`)
      }
    }
    return null
  }

  const primary = await tryList(list, 0)
  if (primary) return primary

  // If GitHub Release assets returned 404 across channels, try auto-discovering
  // another published release in the same repository that actually carries `filename`.
  const ghTarget = allowReleaseDiscovery && saw404 > 0 ? extractGitHubReleaseTarget(list) : null
  if (ghTarget) {
    const discovered = await discoverGitHubReleaseChannels({
      repo: ghTarget.repo,
      excludeTag: ghTarget.releaseTag,
      filename,
      fetchImpl,
      logger,
      logPrefix,
    })
    if (discovered.found && discovered.channels.length > 0) {
      const retry = await tryList(discovered.channels, list.length)
      if (retry) return retry
    }
  }

  const allMissingFromRelease = saw404 > 0 && (ghTarget !== null)
  const finalErr = new Error(
    allMissingFromRelease
      ? `远端 Release 尚未发布 ${filename}（${ghTarget.repo}@${ghTarget.releaseTag} 返回 404）。请先在 GitHub Actions 运行对应镜像构建工作流发布资产，或通过 BOTSCREEN_VM_MIRROR_URL 指定自建镜像源。明细: ${errors.join(' | ')}`
      : `所有镜像通道下载 ${filename} 均失败: ${errors.join(' | ')}`,
  )
  if (allMissingFromRelease) {
    finalErr.code = 'RELEASE_ASSETS_MISSING'
    finalErr.releaseRepo = ghTarget.repo
    finalErr.releaseTag = ghTarget.releaseTag
  }
  throw finalErr
}
