/**
 * Compatibility shim for the vendored virtual-screen module.
 *
 * The original dsh-quay-bot project imports `withFileLock` from its settings store.
 * acdRemote only needs that cooperative file lock, so this module provides the same
 * implementation without pulling in the rest of the DSH settings system.
 *
 * Derived from dsh-quay-bot (MIT License), Copyright (c) 2026 kdczyz.
 */
import { randomUUID } from 'node:crypto'
import { mkdir, open, readFile, rm, stat } from 'node:fs/promises'
import { dirname } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

/** True when `pid` refers to a currently alive local process. */
export const pidAlive = (pid) => {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return error?.code === 'EPERM'
  }
}

/**
 * Cross-process cooperative file lock (`O_CREAT | O_EXCL` with owner `{ pid, token }`
 * verification, immediate dead-PID reclamation, stale fallback, and token-checked release).
 */
export const withFileLock = async (lockPath, task, { timeoutMs = 5_000, staleMs = 15_000 } = {}) => {
  await mkdir(dirname(lockPath), { recursive: true })
  const token = randomUUID()
  const deadline = Date.now() + timeoutMs
  let acquired = false
  while (!acquired) {
    try {
      const handle = await open(lockPath, 'wx')
      try {
        await handle.writeFile(JSON.stringify({ pid: process.pid, token, at: Date.now() }), 'utf8')
      } finally {
        await handle.close().catch(() => undefined)
      }
      acquired = true
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error
      let info = null
      try {
        info = JSON.parse(await readFile(lockPath, 'utf8'))
      } catch {
        info = null
      }
      const st = await stat(lockPath).catch(() => null)
      const ownerDead = info && Number.isInteger(info.pid) && info.pid > 0 && !pidAlive(info.pid)
      const expired = st ? (Date.now() - st.mtimeMs > staleMs) : false
      if (ownerDead || expired || Date.now() >= deadline) {
        await rm(lockPath, { force: true }).catch(() => undefined)
        continue
      }
      await delay(15)
    }
  }
  try {
    return await task()
  } finally {
    try {
      const info = JSON.parse(await readFile(lockPath, 'utf8'))
      if (info?.token === token) await rm(lockPath, { force: true }).catch(() => undefined)
    } catch {
      /* already removed or unreadable */
    }
  }
}
