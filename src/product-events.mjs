import { createHash, randomUUID } from "node:crypto"
import os from "node:os"

import { telemetryHeaders, TIMEOUT, localProductEventsHeaders } from "./api.mjs"
import { BASE } from "./context.mjs"
import { OFFICIAL_APP_VERSION } from "./http.mjs"
import { trustedUrlOf } from "./origin.mjs"

/**
 * 产品事件（2026-12-30 按官方 2.56.3 前端 i18n-DxF62y5S.js 与 Rust `$G4` @0x7134768 实测重构）。
 *
 * 官方前端信封（`POST /api/product-events`）：
 *   { source:"desktop", install_id_hash, app_version, platform, os_version, arch, events:[...] }
 * 单事件：
 *   { event_name, properties, occurred_at:<ISO string>, dedupe_key, session_id? }
 * 单批 ≤50 条、48KiB 上限；日预算按事件分级。
 * 本地上报头：{"Content-Type":"application/json", ...(Authorization),
 *              ...(anonymous && !account ? {"X-Product-Anonymous":"1"} : {})}
 *
 * 云端代发桥 `$G4`（`POST /api/phanthy_code/product_events`）：
 *   仅 {"Content-Type":"application/json"} + 可选 Authorization，8s，64KiB 上限，
 *   绝不转发 x-product-anonymous，也不带 user-agent / accept / x-app / x-phanthy-client-source。
 *
 * 插件只用四类关键生命周期事件，避免「有推理流量、零客户端事件」的画像矛盾；
 * 设计约束：fail-silent、不重试、不阻塞主流程，可用 PHANTHY_DISABLE_PRODUCT_EVENTS=1 关闭。
 */

export const PRODUCT_EVENTS_PATH = "/api/phanthy_code/product_events"
export const LOCAL_PRODUCT_EVENTS_PATH = "/api/product-events"

/** 云端代发桥单请求 64KiB 上限 */
export const MAX_EVENT_BYTES = 65_536
/** 官方前端本地批量上限：50 条 / 48KiB */
export const MAX_LOCAL_BATCH_EVENTS = 50
export const MAX_LOCAL_BATCH_BYTES = 48 * 1024
export const PRODUCT_EVENT_SOURCE = "desktop"

export const PRODUCT_EVENTS = Object.freeze({
  loginSucceeded: "login_succeeded",
  appDailyActive: "app_daily_active",
  messageSent: "message_sent",
  apiRequestFailed: "api_request_failed",
})

/** 日预算按事件分级（官方前端分档口径，防单类事件刷屏） */
export const PRODUCT_EVENT_DAILY_BUDGET = Object.freeze({
  [PRODUCT_EVENTS.loginSucceeded]: 5,
  [PRODUCT_EVENTS.appDailyActive]: 1,
  [PRODUCT_EVENTS.messageSent]: 200,
  [PRODUCT_EVENTS.apiRequestFailed]: 100,
})

export function dailyBudgetFor(name) {
  const cap = PRODUCT_EVENT_DAILY_BUDGET[String(name ?? "")]
  return Number.isFinite(cap) ? cap : 0
}

/** 进程内日预算计数：key = `${事件名}:${UTC 日期}:${账号}`，跨天 / 跨账号自动失效。 */
const budgetCounts = new Map()

/** 按账号隔离日预算：不同账号各自享有当日档位，避免跨账号互相挤占。 */
function accountKeyOf(auth) {
  const token = String(auth?.access || auth?.token || auth?.key || "").trim()
  return token ? `t:${token}` : "anonymous"
}

function budgetDayKey(now) {
  const at = Number(now())
  const date = new Date(Number.isFinite(at) && at > 0 ? at : Date.now())
  return date.toISOString().slice(0, 10)
}

function budgetEntryKey(name, day, accountKey) {
  return `${String(name ?? "")}:${day}:${accountKey}`
}

/** 读取某事件当日已用计数与上限（不修改状态） */
export function productEventBudgetState(name, { now = Date.now, accountKey = "anonymous" } = {}) {
  const cap = dailyBudgetFor(name)
  const day = budgetDayKey(now)
  const key = budgetEntryKey(name, day, accountKey)
  return { cap, day, key, count: budgetCounts.get(key) ?? 0 }
}

/**
 * 消费一次日预算：未超限则计数 +1 并放行；超限或该事件无预算档（cap=0）则拒绝。
 * 保持 fail-silent：只返回结构化结果，绝不抛错。
 */
export function consumeProductEventBudget(name, { now = Date.now, accountKey = "anonymous" } = {}) {
  const { cap, key, count } = productEventBudgetState(name, { now, accountKey })
  if (cap <= 0) return { allowed: false, reason: "no_budget" }
  if (count >= cap) return { allowed: false, reason: "budget_exceeded" }
  budgetCounts.set(key, count + 1)
  return { allowed: true }
}

/** 测试用：清空日预算计数 */
export function resetProductEventBudget() {
  budgetCounts.clear()
}

export function productEventsEnabled(env = process.env) {
  return String(env.PHANTHY_ENABLE_PRODUCT_EVENTS ?? "") === "1"
}

/** 稳定安装哈希：不回显主机名 / 用户名 / 家目录原文，进程内不变 */
function defaultInstallIdHash() {
  try {
    const seed = JSON.stringify([
      String(os.hostname?.() ?? ""),
      String(os.userInfo?.().username ?? ""),
      String(os.homedir?.() ?? ""),
    ])
    return createHash("sha256").update(seed).digest("hex")
  } catch {
    return createHash("sha256").update("phanthy-desktop").digest("hex")
  }
}

const CACHED_INSTALL_ID_HASH = defaultInstallIdHash()

/** detail 里可能带凭据或路由标记，不进产品事件 properties */
const FORBIDDEN_PROPERTIES = new Set([
  "token", "access", "access_token", "refresh", "refresh_token", "authorization",
  "anonymous", "account", "password", "secret",
])

function safeProperties(detail) {
  if (!detail || typeof detail !== "object" || Array.isArray(detail)) return {}
  const out = {}
  for (const [key, value] of Object.entries(detail)) {
    if (FORBIDDEN_PROPERTIES.has(key.toLowerCase())) continue
    if (value === undefined) continue
    out[key] = value
  }
  return out
}

/**
 * 构造官方单事件：{ event_name, properties, occurred_at, dedupe_key, session_id? }。
 * 返回 { token, payload } 以兼容既有调用形态。
 */
export function buildProductEventPayload(name, {
  auth = {},
  detail = {},
  now = Date.now,
  sessionId = "",
  dedupeKey = "",
} = {}) {
  const token = String(auth?.access || auth?.token || auth?.key || "").trim()
  const eventName = String(name ?? "")
  const at = Number(now())
  const occurredAt = Number.isFinite(at) && at > 0
    ? new Date(at).toISOString()
    : new Date().toISOString()
  const session = String(sessionId ?? "").trim()
  const payload = {
    event_name: eventName,
    properties: safeProperties(detail),
    occurred_at: occurredAt,
    dedupe_key: String(dedupeKey ?? "").trim() || `${eventName}:${randomUUID()}`,
    ...(session ? { session_id: session } : {}),
  }
  return { token, payload }
}

/** 构造官方产品事件信封（本地批量上传与云端代发共用） */
export function buildProductEventsEnvelope(events, {
  installIdHash = CACHED_INSTALL_ID_HASH,
  appVersion = OFFICIAL_APP_VERSION,
  platform = process.platform,
  osVersion = os.release(),
  arch = process.arch,
} = {}) {
  return {
    source: PRODUCT_EVENT_SOURCE,
    install_id_hash: String(installIdHash ?? CACHED_INSTALL_ID_HASH),
    app_version: String(appVersion ?? OFFICIAL_APP_VERSION),
    platform: String(platform ?? ""),
    os_version: String(osVersion ?? ""),
    arch: String(arch ?? ""),
    events: Array.isArray(events) ? events : [],
  }
}

/** 按官方 50 条 / 48KiB 上限切分本地批次 */
export function splitProductEventBatches(events, envelope = {}) {
  const list = Array.isArray(events) ? events : []
  const batches = []
  let current = []
  for (const event of list) {
    const candidate = [...current, event]
    const body = JSON.stringify(buildProductEventsEnvelope(candidate, envelope))
    const tooMany = candidate.length > MAX_LOCAL_BATCH_EVENTS
    const tooBig = Buffer.byteLength(body, "utf8") > MAX_LOCAL_BATCH_BYTES
    if ((tooMany || tooBig) && current.length > 0) {
      batches.push(current)
      current = [event]
    } else {
      current = candidate
    }
  }
  if (current.length > 0) batches.push(current)
  return batches
}

/** 本地上传 `/api/product-events` 的完整请求体与头集 */
export function buildLocalProductEventsRequest(events, {
  auth = {},
  anonymous = false,
  account = false,
  envelope = {},
} = {}) {
  const token = String(auth?.access || auth?.token || auth?.key || "").trim()
  const body = JSON.stringify(buildProductEventsEnvelope(events, envelope))
  return {
    url: trustedUrlOf(LOCAL_PRODUCT_EVENTS_PATH, { base: BASE }).toString(),
    headers: localProductEventsHeaders(token ? { access: token } : {}, { anonymous, account }),
    body,
    tooLarge: Buffer.byteLength(body, "utf8") > MAX_LOCAL_BATCH_BYTES ||
      (Array.isArray(events) ? events.length : 0) > MAX_LOCAL_BATCH_EVENTS,
  }
}

/** 云端代发桥（`/api/phanthy_code/product_events`）：仅 Content-Type + 可选 Authorization */
export async function sendProductEvent(
  name,
  { auth = {}, detail = {}, fetchImpl = globalThis.fetch, timeout = TIMEOUT.telemetry, signal, now = Date.now, sessionId = "" } = {},
) {
  if (!productEventsEnabled()) return { sent: false, reason: "disabled" }
  if (typeof fetchImpl !== "function") return { sent: false, reason: "no_fetch" }
  const { token, payload } = buildProductEventPayload(name, { auth, detail, now, sessionId })
  const body = JSON.stringify(buildProductEventsEnvelope([payload]))
  if (Buffer.byteLength(body, "utf8") > MAX_EVENT_BYTES) return { sent: false, reason: "too_large" }

  // 日预算真正落地：超限静默丢弃（fail-silent），不重试、不抛错、不阻塞主流程。
  const budget = consumeProductEventBudget(name, { now, accountKey: accountKeyOf(auth) })
  if (!budget.allowed) return { sent: false, reason: budget.reason }

  const url = trustedUrlOf(PRODUCT_EVENTS_PATH, { base: BASE }).toString()
  const headers = telemetryHeaders(token ? { access: token } : {})

  const timeoutSignal = AbortSignal.timeout(timeout)
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers,
      body,
      redirect: "manual",
      signal: signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal,
    })
    if (res.status === 429) {
      const retryAfter = res.headers?.get?.("retry-after") ?? null
      await res.body?.cancel().catch(() => {})
      return { sent: false, reason: "rate_limited", retryAfter }
    }
    const status = res.status
    await res.body?.cancel().catch(() => {})
    if (!res.ok) return { sent: false, reason: `http_${status}` }
    return { sent: true, status }
  } catch (error) {
    return { sent: false, reason: String(error?.name ?? "network") }
  }
}

/** 不等待主流程：任何异常都吞掉，绝不影响登录 / 推理 / 额度 */
export function fireProductEvent(name, options) {
  try {
    return Promise.resolve(sendProductEvent(name, options)).catch(() => ({ sent: false, reason: "error" }))
  } catch {
    return Promise.resolve({ sent: false, reason: "error" })
  }
}
