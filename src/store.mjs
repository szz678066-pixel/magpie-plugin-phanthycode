import { readFileSync, writeFileSync, mkdirSync, chmodSync, renameSync, rmSync, copyFileSync, existsSync } from "node:fs"
import { createHash, randomUUID } from "node:crypto"
import { homedir } from "node:os"
import { basename, dirname, join, resolve } from "node:path"

const PREFIX = "phanthycode"

export function legacyCacheDir() {
  return join(homedir(), ".cache", "magpie")
}

export function cacheDir() {
  const override = String(process.env.PHANTHY_CACHE_DIR ?? "").trim()
  return override || "D:/MagpieData/phanthycode"
}

function legacyFallbackPath(file) {
  try {
    if (resolve(dirname(file)) !== resolve(cacheDir())) return ""
    const legacy = join(legacyCacheDir(), basename(file))
    return existsSync(legacy) ? legacy : ""
  } catch {
    return ""
  }
}

function safePathPart(value) {
  const text = String(value ?? "")
  return /^[A-Za-z0-9_-]+$/.test(text) ? text : createHash("sha256").update(text).digest("hex").slice(0, 32)
}

export function fileOf(kind, { siteId, account } = {}) {
  const parts = [PREFIX, safePathPart(kind)]
  if (siteId) parts.push(safePathPart(siteId))
  const name = parts.join("-") + (account ? `__${safePathPart(account)}` : "") + ".json"
  return join(cacheDir(), name)
}

/**
 * 读一个 JSON 文件，把「读不出来」和「没有记录」分开报。
 * reason 取值：
 *   - "ok"         读到了，value 是解析结果
 *   - "missing"    文件确实不存在（ENOENT）—— 这才是「没有记录」
 *   - "invalid"    文件在，但内容不是合法 JSON —— 按「没有记录」处理（SPEC §十九：读失败一律当没有）
 *   - "unreadable" 文件在，但这次没读到（EACCES / EPERM / EBUSY / EISDIR / ENOTDIR / EMFILE / …）
 *
 * 为什么必须分：凭据丢了可以重登一次，设备身份丢了**没有**可重建的来源
 * （installationId 由 identity 公钥派生）。把 unreadable 当成「没有记录」，
 * 上层就会另铸一把 identity 并覆盖原文件 —— 同一台机器换了设备，账号侧可能直接
 * 进 desktop_installation_conflict 终态（PROTOCOL-INFERENCE §十二）。
 */
export function readJsonState(file) {
  let text = ""
  try {
    text = readFileSync(file, "utf8")
  } catch (error) {
    const code = String(error?.code ?? "")
    if (code === "ENOENT") {
      const legacy = legacyFallbackPath(file)
      if (legacy) {
        try {
          mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
          copyFileSync(legacy, file)
          text = readFileSync(file, "utf8")
        } catch (legacyErr) {
          try {
            text = readFileSync(legacy, "utf8")
          } catch (readErr) {
            return { ok: false, value: null, reason: "unreadable", error: readErr }
          }
        }
      } else {
        return { ok: false, value: null, reason: "missing", error }
      }
    } else {
      return { ok: false, value: null, reason: "unreadable", error }
    }
  }
  try {
    const value = JSON.parse(text)
    return { ok: true, value: value ?? null, reason: "ok", error: null }
  } catch (error) {
    return { ok: false, value: null, reason: "invalid", error }
  }
}

export function readJson(file, fallback = null) {
  const state = readJsonState(file)
  return state.ok ? state.value ?? fallback : fallback
}

/** 同步短延迟（重命名重试用）；Atomics.wait 不可用时退化为忙等，绝不抛错。 */
function sleepSync(ms) {
  if (!(ms > 0)) return
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms)
  } catch {
    const end = Date.now() + ms
    while (Date.now() < end) {
      // 忙等兜底
    }
  }
}

/**
 * 原子重命名：Windows 上目标文件被占用时 renameSync 会抛 EPERM / EBUSY（甚至 EACCES），
 * 旧实现一次失败就整体写失败（saveInstallation 502 且无重试）。这里对这几种可重试码做
 * 有限次退避重试，保持「临时文件 + rename」的原子写语义；不可重试码立即抛出。
 */
export function renameWithRetry(tmp, file, { retries = 5, baseDelayMs = 10, rename = renameSync } = {}) {
  let lastError
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      rename(tmp, file)
      return true
    } catch (error) {
      lastError = error
      const code = String(error?.code ?? "")
      if (!(code === "EPERM" || code === "EBUSY" || code === "EACCES" || code === "ENOTEMPTY")) break
      if (attempt === retries) break
      sleepSync(baseDelayMs * (attempt + 1))
    }
  }
  throw lastError
}

export function writeJson(file, value) {
  let tmp = null
  try {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    // mkdirSync 的 mode 会受 umask（常见 022）影响成 0755；显式 chmod 才保证私钥目录 0700。
    if (process.platform !== "win32") chmodSync(dirname(file), 0o700)
    tmp = `${file}.${process.pid}.${randomUUID()}.tmp`
    writeFileSync(tmp, JSON.stringify(value), { mode: 0o600, flag: "wx" })
    renameWithRetry(tmp, file)
    return true
  } catch {
    if (tmp) {
      try {
        rmSync(tmp, { force: true })
      } catch {
      }
    }
    return false
  }
}

export function calendar(now, timeZone) {
  const parts = Object.fromEntries(new Intl.DateTimeFormat("en-CA", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  }).formatToParts(now).map((part) => [part.type, part.value]))
  return {
    day: `${parts.year}-${parts.month}-${parts.day}`,
    time: `${parts.hour}:${parts.minute}`,
    hour: Number(parts.hour),
  }
}

export function removeJson(file) {
  try {
    rmSync(file, { force: true })
    return true
  } catch {
    return false
  }
}
