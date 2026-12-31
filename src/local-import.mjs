import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"

export const CREDENTIAL_DIR = ".phanthy-code"

export const CREDENTIAL_FILE = ".credentials.json"

export const OAUTH_NODE = "claudeAiOauth"

export const CONFIG_DIR_ENV = "PHANTHY_CONFIG_DIR"

/**
 * 官方 `Ih()` 支持 `PHANTHY_CONFIG_DIR` 覆盖配置目录；导入时按同一口径定位 .credentials.json。
 */
export function credentialsFile(home = homedir(), env = process.env) {
  const override = String(env?.[CONFIG_DIR_ENV] ?? "").trim()
  return join(override || home, override ? "" : CREDENTIAL_DIR, CREDENTIAL_FILE)
}

export function candidateFiles(home = homedir(), env = process.env) {
  const override = String(env?.[CONFIG_DIR_ENV] ?? "").trim()
  const out = [credentialsFile(home, env)]
  // PHANTHY_CONFIG_DIR 覆盖时再补默认落点作为兜底；未覆盖时 credentialsFile(home, env)
  // 本身就是 ~/.phanthy-code/.credentials.json，不能重复塞同一个候选。
  if (override) {
    out.push(join(home, CREDENTIAL_DIR, CREDENTIAL_FILE))
  }
  return out
}

export class LocalImportError extends Error {
  constructor(message, { reason = "local_import_refused" } = {}) {
    super(message)
    this.name = "LocalImportError"
    this.code = "invalid_request"
    this.status = 400
    this.reason = reason
  }
}

export function describe(value, depth = 0) {
  if (value === null) return "null"
  if (Array.isArray(value)) return depth > 1 ? "array" : value.map((item) => describe(item, depth + 1))
  if (typeof value === "object") {
    if (depth > 1) return "object"
    const out = {}
    for (const key of Object.keys(value)) out[key] = describe(value[key], depth + 1)
    return out
  }
  return typeof value
}

const ACCESS_KEYS = ["accessToken", "access_token", "access"]
const REFRESH_KEYS = ["refreshToken", "refresh_token", "refresh"]
const DEVICE_KEYS = ["privateKey", "private_key", "ed25519", "device_private_key", "desktop_inference_token"]
const BRIDGE_KEYS = ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "phanthyBaseUrl"]

function dig(object, keys) {
  for (const key of keys) {
    if (object && typeof object === "object" && key in object) return { key, value: object[key] }
  }
  return null
}

export function oauthNode(config) {
  if (!config || typeof config !== "object") return null
  const node = config[OAUTH_NODE]
  return node && typeof node === "object" ? node : config
}

export function remainingSeconds(expiresAt, now = Date.now()) {
  const ms = Number(expiresAt)
  if (!Number.isFinite(ms) || ms <= 0) return null
  return Math.round((ms - nowMs(now)) / 1000)
}

/** 统一 now 为函数，同时兼容直接传数值时间戳 */
function nowMs(now = Date.now) {
  const raw = typeof now === "function" ? now() : now === undefined ? Date.now() : now
  const ms = Number(raw)
  return Number.isFinite(ms) ? ms : Date.now()
}

// 已解析的凭据对象只保存在 WeakMap，绝不挂到 detection 返回值上（防 token 泄露到摘要/日志）。
const parsedEntries = new WeakMap()

export function classifyCredential(config, { now = Date.now } = {}) {
  if (!config || typeof config !== "object") {
    return { kind: "empty", importable: false, reason: "配置不是对象", fields: [], expired: null, remainingSeconds: null }
  }
  const node = oauthNode(config)
  const fields = Object.keys(node ?? {})

  if (dig(node, DEVICE_KEYS)) {
    return { kind: "device_secret", importable: false, reason: "含设备私钥或推理令牌，规则禁止复制设备会话", fields, expired: null, remainingSeconds: null }
  }
  if (dig(node, BRIDGE_KEYS)) {
    return {
      kind: "bridge_bearer",
      importable: false,
      reason: "这是桌面端内部桥的 Bearer/地址，只在桌面进程内有效，不是云端 OAuth 凭据",
      fields,
      expired: null,
      remainingSeconds: null,
    }
  }

  const access = dig(node, ACCESS_KEYS)
  const refresh = dig(node, REFRESH_KEYS)
  const expiresAt = node?.expiresAt ?? node?.expires_at ?? node?.expires
  const left = remainingSeconds(expiresAt, now)

  if (!access || typeof access.value !== "string" || !access.value.trim()) {
    if (refresh) {
      return {
        kind: "refresh_only",
        importable: false,
        reason: "只有 refresh_token：导入后插件一刷新，桌面端就会因 invalid_grant 掉线",
        fields,
        expired: null,
        remainingSeconds: null,
      }
    }
    return { kind: "unknown", importable: false, reason: "没有可识别的云端 access token", fields, expired: null, remainingSeconds: null }
  }

  if (left === null) {
    return {
      kind: "cloud_access_no_expiry",
      importable: false,
      reason: "缺少 expiresAt：无法确认 token 是否还有效，不猜",
      fields,
      expired: null,
      remainingSeconds: null,
    }
  }
  if (left <= 0) {
    return {
      kind: "cloud_access_expired",
      importable: false,
      reason: `access token 已过期 ${Math.abs(left)} 秒，请用浏览器 OAuth（不会使用 refresh_token 顶掉本机登录）`,
      fields,
      expired: true,
      remainingSeconds: left,
    }
  }
  return {
    kind: "cloud_access",
    importable: true,
    reason: `云端 access token，剩余 ${left} 秒`,
    fields,
    expired: false,
    remainingSeconds: left,
  }
}

// 只保留错误类型/errno 这类短标识：JSON.parse 的 message 会回显输入片段，
// 而这里的输入是含 accessToken / refreshToken 的凭据文件（R10），原文绝不进日志与界面。
function errorKindOf(error) {
  const raw = String(error?.code ?? error?.name ?? "Error")
  const safe = raw.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40)
  return safe || "Error"
}

export function detectLocalLogin({
  home = homedir(),
  now = Date.now,
  readFile = (path) => readFileSync(path, "utf8"),
  exists = (path) => existsSync(path),
  env = process.env,
  files = candidateFiles(home, env),
} = {}) {
  const candidates = []
  for (const file of files) {
    const present = Boolean(exists(file))
    const entry = { file, exists: present }
    if (present) {
      try {
        const parsed = JSON.parse(readFile(file))
        parsedEntries.set(entry, parsed)
        entry.shape = describe(parsed)
        entry.classification = classifyCredential(parsed, { now })
      } catch (error) {
        // R10：原来直接存 error.message，会把凭据文件片段带进 summarizeDetection 的行文本
        entry.parseError = `读取或解析失败（${errorKindOf(error)}）`
      }
    }
    candidates.push(entry)
  }

  const importable = candidates.find((entry) => entry.classification?.importable)
  return {
    file: files[0] ?? "",
    found: candidates.some((entry) => entry.exists),
    importable: Boolean(importable),
    candidate: importable ?? null,
    candidates,
  }
}

export function readImportedAccess({
  home = homedir(),
  now = Date.now,
  readFile = (path) => readFileSync(path, "utf8"),
  exists = (path) => existsSync(path),
  env = process.env,
} = {}) {
  const detection = detectLocalLogin({ home, now, readFile, exists, env })
  const entry = detection.candidate
  if (!entry) {
    const expired = detection.candidates.find((item) => item.classification?.kind === "cloud_access_expired")
    if (expired) {
      throw new LocalImportError(
        `本机 access token 已过期 ${Math.abs(expired.classification.remainingSeconds)} 秒，请用浏览器 OAuth` +
          "（不会用 refresh_token 顶掉本机登录）",
        { reason: "local_token_expired" },
      )
    }
    const reasons = detection.candidates
      .map((item) => (item.exists ? item.classification?.reason ?? item.parseError : "文件不存在"))
      .filter(Boolean)
    throw new LocalImportError(
      `没有可导入的云端登录（${reasons.join("；") || "未找到凭据文件"}）。` +
        "插件只导入未过期的云端 access token，不会使用 refresh_token、推理令牌或设备私钥。",
      { reason: "local_login_not_importable" },
    )
  }

  // 复用 detectLocalLogin 已经解析出的对象，避免二次读盘 + JSON.parse
  const parsed = parsedEntries.get(entry) ?? JSON.parse(readFile(entry.file))
  const node = oauthNode(parsed)
  const hit = dig(node, ACCESS_KEYS)
  const access = typeof hit?.value === "string" ? hit.value.trim() : ""
  if (!access) throw new LocalImportError("云端 access token 为空，无法导入", { reason: "local_access_empty" })

  const expires = Number(node?.expiresAt ?? node?.expires_at ?? node?.expires) || 0
  const left = remainingSeconds(expires, now)
  if (left === null) throw new LocalImportError("凭据缺少 expiresAt，无法确认有效期", { reason: "local_expiry_missing" })
  if (left <= 0) {
    throw new LocalImportError(`本机 access token 已过期 ${Math.abs(left)} 秒，请用浏览器 OAuth`, {
      reason: "local_token_expired",
    })
  }

  return { access, expires, remainingSeconds: left, sourceFile: entry.file, importedAt: nowMs(now) }
}

export function summarizeDetection(detection) {
  const lines = detection.candidates.map((entry) => {
    if (!entry.exists) return `${entry.file}: 不存在`
    if (entry.parseError) return `${entry.file}: 存在但无法解析（${entry.parseError}）`
    const classification = entry.classification
    const keys = classification?.fields ?? []
    const left = classification?.remainingSeconds
    const state = classification?.importable
      ? `可导入（剩余 ${left} 秒）`
      : `不可导入（${classification?.reason ?? "未知"}）`
    return `${entry.file}: 存在 · 字段 ${keys.join(",") || "无"} · 分类 ${classification?.kind ?? "unknown"} · ${state}`
  })
  return { found: detection.found, importable: detection.importable, lines }
}
