import { MAX_BODY_PREFIX_BYTES, MAX_SUCCESS_BODY_BYTES, readPrefixResult } from "./body-read.mjs"
import { clockSkewMsOf } from "./clock-skew.mjs"
import {
  CODE_VALUES,
  CODES,
  OFFICIAL_CLIENT_SOURCE,
  OFFICIAL_UA,
  baseHeaders,
  isLoginBroken,
  retryAfter,
} from "./http.mjs"
import { trustedUrlOf } from "./origin.mjs"
import { isAccountDisabled } from "./status.mjs"

export { clockSkewMsOf, MAX_SUCCESS_BODY_BYTES }

export class ApiError extends Error {
  constructor(message, { status = 0, code = "", url = "", body } = {}) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.code = code
    this.url = url
    this.body = body
  }
}

export const TIMEOUT = {
  short: 10_000,
  activity: 12_000,
  telemetry: 8_000,
  long: 120_000,
  stream: 300_000,
}

/**
 * 可重试的状态：限流与上游暂不可用。
 * **只对幂等方法重试**——`/v1/messages` 这类计费生成绝不自动重试（可能已经扣费）。
 */
export const RETRYABLE_STATUS = new Set([429, 503])

/** 单次等待超过这个预算就不重试了，直接把 429/503 交给宿主自己去冷却 */
export const RETRY_BUDGET_MS = 8_000

/**
 * 端点级头集拆分（禁止给所有端点套推理/数据面全家桶）：
 *   family="data"    官方数据面 5 头（baseHeaders + content-type）
 *   family="catalog" 官方模型目录 2 头（authorization + accept: application/json）
 *   family="signed"  官方签名活动桥：只发显式 extra + Bearer，
 *                    绝不注入 user-agent / x-app / x-phanthy-client-source
 *
 * 2026-12-30 按 2.56.3 二进制细分的端点族（见 GRANULAR_FAMILIES）：
 *   qrbData / catalogNoCache / profile / usageSummary / tokenCode / tokenRefresh /
 *   telemetry / localEvents
 */
const GRANULAR_FAMILIES = Object.freeze({
  // qrb() @0x712c24f：数据面通用 5 头，声明 desktop 但不带 x-app
  qrbdata: {
    headers: () => ({
      accept: "application/json",
      "content-type": "application/json",
      "user-agent": OFFICIAL_UA,
      "x-phanthy-client-source": OFFICIAL_CLIENT_SOURCE,
    }),
    bearer: true,
  },
  // 模型目录 @0x689f940：Accept + Cache-Control: no-cache
  catalognocache: {
    headers: () => ({ accept: "application/json", "cache-control": "no-cache" }),
    bearer: true,
  },
  // RX4() @0x712e5d0 /api/oauth/usage/summary 与 /api/oauth/profile 附近：仅 Accept（8s）
  profile: { headers: () => ({ accept: "application/json" }), bearer: true },
  usagesummary: { headers: () => ({ accept: "application/json" }), bearer: true },
  // /oauth/token code 换票：仅 Content-Type（20s），不显式发 UA / Authorization
  tokencode: {
    headers: () => ({ "content-type": "application/x-www-form-urlencoded" }),
    bearer: false,
  },
  // /oauth/token refresh @0x5f59cde：Content-Type + Accept（8s），不显式发 UA
  tokenrefresh: {
    headers: () => ({ "content-type": "application/json", accept: "application/json" }),
    bearer: false,
  },
  // 云端产品事件代发 $G4 @0x7134768：仅 Content-Type + 可选 Authorization（8s，64KiB）
  telemetry: { headers: () => ({ "content-type": "application/json" }), bearer: true },
  // 本地上传 /api/product-events：Content-Type + 可选 Authorization / X-Product-Anonymous
  localevents: { headers: () => ({ "content-type": "application/json" }), bearer: true },
})

/**
 * 把 Bearer 注入头集。不变式：
 * - 调用方显式给出的非空 authorization（如 `Basic xyz`）一律原样保留，绝不覆盖；
 * - 显式空值 / 裸 `Bearer` 视为无效凭据，按既有不变式不外发，删掉后视同缺头再注入；
 * - 只有缺头时才注入 token。
 */
function attachBearer(headers, auth) {
  const has = Object.prototype.hasOwnProperty.call(headers, "authorization")
  if (has) {
    const value = String(headers.authorization ?? "").trim()
    if (value && !/^Bearer\s*$/i.test(value)) return headers
    delete headers.authorization
  }
  const token = auth?.access || auth?.token || auth?.key
  if (token) headers.authorization = `Bearer ${String(token).trim()}`
  return headers
}

export function headersFor(auth = {}, extra = {}, { family = "data" } = {}) {
  const kind = String(family ?? "data").toLowerCase()
  if (kind !== "data" && kind !== "catalog" && kind !== "signed") {
    const spec = GRANULAR_FAMILIES[kind]
    if (!spec) throw new TypeError(`headersFor: 未知头集 family=${String(family)}`)
    const headers = Object.assign(spec.headers(), extra)
    return spec.bearer ? attachBearer(headers, auth) : headers
  }
  const headers = kind === "data"
    ? baseHeaders({ "content-type": "application/json" })
    : kind === "catalog" ? { accept: "application/json" } : {}
  const merged = Object.assign(headers, extra)
  // 显式 authorization 一律保留（含空值 / 裸 Bearer 按既有不变式处理）；仅缺头时注入 token。
  if (Object.prototype.hasOwnProperty.call(merged, "authorization")) {
    const value = String(merged.authorization ?? "").trim()
    if (value && !/^Bearer\s*$/i.test(value)) return merged
    delete merged.authorization
  }
  const token = auth?.access || auth?.token || auth?.key
  if (token) merged.authorization = `Bearer ${String(token).trim()}`
  return merged
}

/** 供 phanthy-api.mjs / oauth.mjs / product-events.mjs 按调用点精确接线的新家族函数 */
export const qrbDataHeaders = (auth = {}, extra = {}) => headersFor(auth, extra, { family: "qrbData" })
export const profileHeaders = (auth = {}, extra = {}) => headersFor(auth, extra, { family: "profile" })
export const usageSummaryHeaders = (auth = {}, extra = {}) => headersFor(auth, extra, { family: "usageSummary" })
export const catalogNoCacheHeaders = (auth = {}, extra = {}) => headersFor(auth, extra, { family: "catalogNoCache" })
export const tokenCodeHeaders = (extra = {}) => headersFor({}, extra, { family: "tokenCode" })
export const tokenRefreshHeaders = (extra = {}) => headersFor({}, extra, { family: "tokenRefresh" })
export const telemetryHeaders = (auth = {}, extra = {}) => headersFor(auth, extra, { family: "telemetry" })
export function localProductEventsHeaders(auth = {}, { anonymous = false, account = false } = {}) {
  return headersFor(auth, anonymous && !account ? { "x-product-anonymous": "1" } : {}, { family: "localEvents" })
}

export async function read(res, url = "") {
  // 有界读取：错误路径用 64KiB 前缀；成功信封放宽到 4MiB，避免合法大响应被截断。
  const limit = res.ok ? MAX_SUCCESS_BODY_BYTES : MAX_BODY_PREFIX_BYTES
  const { text, bytes, truncated } = await readPrefixResult(res, limit)
  if (res.status >= 300 && res.status < 400) {
    const message = `上游返回 HTTP ${res.status} 重定向，已拒绝自动跟随`
    const body = { error: { code: CODES.upstreamUnavailable, message } }
    throw new ApiError(message, { status: 502, code: CODES.upstreamUnavailable, url, body })
  }
  let body
  try {
    body = text ? JSON.parse(text) : {}
  } catch {
    // 成功路径被上限截断：明确报错，绝不伪装成 invalid_request。
    if (res.ok && truncated) {
      const message = `成功响应超过 ${MAX_SUCCESS_BODY_BYTES} 字节上限（已读 ${bytes} 字节），已拒绝解析`
      throw new ApiError(message, { status: 502, code: CODES.upstreamError, url })
    }
    // 绝不回显上游原文：HTML / 登录页 / 错误页可能夹带凭据或内部信息。
    // 保留前缀文本仅用于登录失效判定，不写入 error（防 JSON.stringify 泄露）。
    const loginBroken = isLoginBroken(res.status, { _text: text })
    throw Object.assign(
      new ApiError(`返回的不是 JSON（HTTP ${res.status}）`, {
        status: res.status,
        code: loginBroken ? CODES.sessionExpired : errorCodeFor(res.status, {}),
        url,
      }),
      {
        upstreamCode: "",
        vendorStatus: res.status,
        // 该分支同样带原始 Retry-After，交给调用方决定退避；read 本身不睡。
        retryAfterRaw: res.headers?.get?.("retry-after") ?? null,
      },
    )
  }
  if (!res.ok) {
    const rawCode = body?.error?.code ?? body?.code
    const upstreamCode = typeof rawCode === "string" ? rawCode.trim() : ""
    const code = KNOWN_CODES.has(upstreamCode) ? upstreamCode : errorCodeFor(res.status, body)
    const message =
      String(body?.error?.message ?? body?.message ?? body?.detail ?? "").trim() || `HTTP ${res.status}`
    const status = code === CODES.accountDisabled ? 403 : res.status
    throw Object.assign(new ApiError(message, { status, code, url, body }), {
      upstreamCode,
      vendorStatus: res.status,
      // 带上原始 Retry-After，交给调用方决定退避；read 本身不睡
      retryAfterRaw: res.headers?.get?.("retry-after") ?? null,
    })
  }
  return body
}

/**
 * 从错误上还原 Retry-After 并算出等待毫秒数。
 * 复用 http.mjs 的 retryAfter（已单测覆盖秒数 / HTTP-date / 1–60 秒钳制 / 5s→20s→20s 缺省退避）。
 */
export function retryDelayOf(error, attempt = 0, { now = Date.now } = {}) {
  const raw = error?.retryAfterRaw
  const response = raw == null
    ? null
    : { headers: { get: (key) => (String(key).toLowerCase() === "retry-after" ? raw : null) } }
  return retryAfter(response, attempt, { now })
}

export function isAbortError(error, signal) {
  return signal?.aborted === true || error?.name === "AbortError" || error?.name === "TimeoutError"
}

/**
 * 重试等待。**被 await 的定时器不能 unref**：unref 后若无其它句柄，
 * Node 会在等待期间静默 exit 0，重试永远不发生。保留可取消性（resolve 即完成）。
 */
function sleep(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, Math.max(0, ms))
    if (timer && typeof timer.ref === "function") timer.ref()
  })
}

const KNOWN_CODES = new Set(CODE_VALUES)

export function errorCodeFor(status, body) {
  const text = `${body?.error?.code ?? ""} ${body?.error?.message ?? ""} ${body?.message ?? ""}`.toLowerCase()
  if (isAccountDisabled(text)) return CODES.accountDisabled
  switch (Number(status)) {
    case 400:
      return /audit|risk|content.?policy|违规|风控/.test(text) ? CODES.auditBlocked : CODES.invalidRequest
    case 401:
      return CODES.sessionExpired
    case 402:
      return CODES.quotaExhausted
    case 403:
      if (/missing_or_expired_plan|no active plan|not subscribed|subscription required|plan_required/.test(text)) {
        return CODES.planRequired
      }
      return CODES.upstreamError
    case 404:
      return CODES.modelNotFound
    case 409:
      return CODES.concurrencyConflict
    case 429:
      return CODES.rateLimited
    case 501:
      return CODES.notImplemented
    case 504:
      return CODES.upstreamTimeout
    default:
      if (Number(status) >= 500) return CODES.upstreamUnavailable
      return CODES.invalidRequest
  }
}

export async function get(
  path,
  auth,
  {
    timeout = TIMEOUT.short,
    method = "GET",
    body,
    headers,
    family = "data",
    fetchImpl = globalThis.fetch,
    signal,
    retries,
    sleep: sleepImpl = sleep,
    now: nowImpl = Date.now,
  } = {},
) {
  const url = trustedUrlOf(path).href
  const verb = String(method).toUpperCase()
  // 幂等读（模型目录 / 额度 / profile / rewards）遇到 429、503 可以按 Retry-After 重试一次；
  // 计费生成与非幂等写（POST）永远只发一次。
  const maxRetries = verb === "GET" ? Math.max(0, Math.min(2, retries ?? 1)) : 0
  const send = async () => {
    const timeoutSignal = AbortSignal.timeout(timeout)
    const res = await fetchImpl(url, {
      method: verb,
      headers: headersFor(auth, headers, { family }),
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "manual",
      signal: signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal,
    })
    return read(res, url)
  }
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await send()
    } catch (error) {
      if (isAbortError(error, signal) || attempt >= maxRetries) throw error
      const status = Number(error?.vendorStatus ?? error?.status ?? 0)
      if (!RETRYABLE_STATUS.has(status)) throw error
      const wait = retryDelayOf(error, attempt, { now: nowImpl })
      // 上游要求等太久就别耗着了：直接把 429/503 交给宿主，由它的冷却机制处理
      if (wait > RETRY_BUDGET_MS) throw error
      await sleepImpl(wait)
    }
  }
}

export function asModelError(e, modelId = "") {
  if (!(e instanceof ApiError)) return e
  const looksLikeModel = /model|模型|not found|不存在|no access|未开通/i.test(String(e.message))
  if (looksLikeModel) {
    return Object.assign(
      new ApiError(e.message, { status: 404, code: CODES.modelNotFound, url: e.url, body: e.body }),
      { modelId },
    )
  }
  return e
}

export function asSignInExpired(message = "登录已失效") {
  return Object.assign(new Error(message), { signIn: "expired" })
}

export function isAuthFailure(e) {
  if (!(e instanceof ApiError)) return false
  // 非 JSON 分支没有可解析 body，靠 code 判定；JSON 分支同时保留正文文案判定。
  if (e.code === CODES.sessionExpired) return true
  return isLoginBroken(e.status, e.body ?? e.message)
}

export function isQuotaRefusal(e) {
  if (!(e instanceof ApiError)) return false
  if (e.status === 402) return true
  return e.code === CODES.planRequired || e.code === CODES.quotaExhausted
}
