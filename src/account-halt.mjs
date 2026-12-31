import { rmSync } from "node:fs"

import { ApiError } from "./api.mjs"
import { CODES } from "./http.mjs"
import { isAccountDisabled } from "./status.mjs"
import { fileOf, readJson, writeJson } from "./store.mjs"

/**
 * 账号级终局熔断（2026-12-29 新增）。
 *
 * 2026-12-28 本机 usage.jsonl 记录过「3 秒内 200 → 两次 403 当前账户已被封禁」。
 * 封禁是服务端持久化状态，继续换票 / 切模型 / 重试只会把画像继续送进风控。
 * 这里在首次识别到封禁文案或 disabled_account / account_frozen 后落盘 24 小时停手：
 * 期间该账号不发任何出站请求，保留登录态（`X-Magpie-Sign-In: kept`），不重登、不试探。
 */

export const ACCOUNT_HALT_MS = 24 * 60 * 60_000

/** assertNotHalted 热路径内存缓存 TTL（1–5s 内避免重复同步读盘） */
export const HALT_CACHE_TTL_MS = 3_000

const memoryHalts = new Map()

/**
 * 终局封禁的命中标记。落盘的 reason 只允许是「命中的标记片段或 code」，
 * 绝不落上游回显的请求原文（可能夹带凭据 / 请求体），否则等于凭据明文进磁盘与日志。
 */
const BAN_MARKER_PATTERNS = [
  /当前账户已被封禁/,
  /账户已被封禁/,
  /账号已被封禁/,
  /请加微信群联系客服处理/,
  /disabled_account/i,
  /account_frozen/i,
  /account_disabled/i,
]

const BAN_MARKERS = new RegExp(BAN_MARKER_PATTERNS.map((pattern) => pattern.source).join("|"), "i")

export function isTerminalBan(text) {
  const value = String(text ?? "")
  return isAccountDisabled(value) || BAN_MARKERS.test(value)
}

/**
 * 把任意上游文本归一成可安全落盘的熔断原因：只保留第一个命中的标记片段；
 * 若命中 isAccountDisabled 但无上述标记，则落 code "account_disabled"；
 * 其余情况落通用 code "terminal_ban"。绝不返回原文。
 */
export function sanitizeHaltReason(text) {
  const value = String(text ?? "")
  for (const pattern of BAN_MARKER_PATTERNS) {
    const match = pattern.exec(value)
    if (match) return match[0]
  }
  if (isAccountDisabled(value)) return "account_disabled"
  return "terminal_ban"
}

export function haltFile(account) {
  return fileOf("account-halt", { account: String(account ?? "") })
}

export function readHalt(account, { now = Date.now } = {}) {
  const data = readJson(haltFile(account), null)
  if (!data || typeof data !== "object") return null
  const at = Number(data.at)
  const ttl = Number(data.ttlMs) > 0 ? Number(data.ttlMs) : ACCOUNT_HALT_MS
  if (!Number.isFinite(at) || at <= 0) return null
  if (Number(now()) - at >= ttl) return null
  return { ...data, at, ttlMs: ttl, expiresAt: at + ttl }
}

function memoryHaltOf(key, current) {
  const hit = memoryHalts.get(key)
  if (!hit) return null
  const ttl = Number(hit.record.ttlMs) > 0 ? Number(hit.record.ttlMs) : ACCOUNT_HALT_MS
  if (current - hit.cachedAt >= HALT_CACHE_TTL_MS || current - hit.record.at >= ttl) {
    memoryHalts.delete(key)
    return null
  }
  return hit.record
}

export function markHalt(account, options = {}) {
  const key = String(account ?? "").trim()
  if (!key) return null
  // 兼容字符串 shorthand：markHalt(account, text) 与 markHalt(account, { reason: text }) 等价。
  const opts = typeof options === "string"
    ? { reason: options }
    : options && typeof options === "object" ? options : {}
  const { reason = "", now = Date.now, ttlMs = ACCOUNT_HALT_MS } = opts
  const current = Number(now())
  // 只落命中片段 / code，绝不落上游回显原文（可能夹带凭据）。
  const record = { schemaVersion: 1, at: current, ttlMs, reason: sanitizeHaltReason(reason) }
  // 先写内存级熔断：即使落盘失败，后续 assertNotHalted 也立即生效，绝不 fail-open。
  memoryHalts.set(key, { record, cachedAt: current })
  if (!writeJson(haltFile(key), record)) {
    throw new ApiError(
      `账号终局熔断记录写盘失败，已启用内存级熔断（${key.slice(0, 8)}…），` +
        "本次及后续请求立即停止对该账号的任何出站；请检查缓存目录权限或磁盘空间。",
      { status: 503, code: CODES.internalError },
    )
  }
  return record
}

export function clearHalt(account) {
  memoryHalts.delete(String(account ?? ""))
  try {
    rmSync(haltFile(account), { force: true })
  } catch {
  }
}

export function assertNotHalted(account, { now = Date.now } = {}) {
  const key = String(account ?? "")
  const current = Number(now())
  const halt = memoryHaltOf(key, current) ?? readHalt(key, { now: () => current })
  if (!halt) return false
  memoryHalts.set(key, { record: halt, cachedAt: current })
  throw new ApiError(
    "账号已触发服务端封禁/禁用终局，插件已停止对该账号的一切出站请求（24 小时内不重试、不换票、不切模型）；" +
      "登录态保留，请通过官方客服核实或申诉后再恢复使用。" +
      (halt.reason ? ` 首次识别：${halt.reason}` : ""),
    { status: 403, code: CODES.accountDisabled },
  )
}
