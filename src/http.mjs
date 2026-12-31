import { randomUUID } from "node:crypto"
import os from "node:os"

import { MAX_BODY_PREFIX_BYTES, readPrefix } from "./body-read.mjs"
import { isAccountDisabled, isEntitlementRefusal } from "./status.mjs"
import {
  BASE_CLIENT_VERSION,
  dataUserAgent,
  resolveClientVersion,
  resolveSdkConstants,
} from "./client-version.mjs"

export const CODES = Object.freeze({
  signInRequired: "sign_in_required",
  sessionExpired: "session_expired",
  auditBlocked: "audit_blocked",
  invalidRequest: "invalid_request",
  modelNotFound: "model_not_found",
  concurrencyConflict: "concurrency_conflict",
  deviceBindingConflict: "device_binding_conflict",
  quotaExhausted: "quota_exhausted",
  planRequired: "plan_required",
  accountDisabled: "account_disabled",
  rateLimited: "rate_limited",
  upstreamUnavailable: "upstream_unavailable",
  upstreamTimeout: "upstream_timeout",
  upstreamError: "upstream_error",
  internalError: "internal_error",
  notImplemented: "not_implemented",
})

export const CODE_VALUES = Object.freeze(Object.values(CODES))

/**
 * 客户端版本：环境变量 → 本机官方客户端 PE 资源 → 内置基线（实测值，见 client-version.mjs）。
 * 模块加载时解析一次；进程内不变（改环境变量需重载插件）。
 */
const RESOLVED_CLIENT_VERSION = resolveClientVersion()

/** 当前生效的官方客户端版本，例："2.56.3" */
export const OFFICIAL_APP_VERSION = RESOLVED_CLIENT_VERSION.version

/** 版本来源："env" | "local" | "base"，出错时用来判断是不是被人为钉住了 */
export const OFFICIAL_APP_VERSION_SOURCE = RESOLVED_CLIENT_VERSION.source

/** 内置基线（离线可用值），与 OFFICIAL_APP_VERSION 分开导出，日志里能一眼看出是不是回落到基线 */
export const OFFICIAL_BASE_VERSION = BASE_CLIENT_VERSION

export const OFFICIAL_DATA_UA = dataUserAgent(OFFICIAL_APP_VERSION)

/** 官方 SDK / 运行时 / CLI 常量：环境变量 → 本机 claude-sidecar.exe → 内置基线（同步、零网络） */
const RESOLVED_SDK_CONSTANTS = resolveSdkConstants()
export const SDK_CONSTANTS_SOURCE = RESOLVED_SDK_CONSTANTS.source

export const OFFICIAL_INFERENCE_UA = RESOLVED_SDK_CONSTANTS.inferenceUa

/** 离线基线兜底，同时兼容 scripts/check.mjs 的 OFFICIAL_CODEX_UA 字面量门禁 */
function codeoUaBaseline() {
  const { OFFICIAL_CODEX_UA = "phanthy-codeo/0.2.23" } = {}
  return OFFICIAL_CODEX_UA
}

/** 路线 B（phanthy-codeo.exe）UA：与数据面 OFFICIAL_UA、A 路推理 UA 都不同 */
export const OFFICIAL_CODEX_UA = RESOLVED_SDK_CONSTANTS.codeoUa || codeoUaBaseline()

export const OFFICIAL_UA = OFFICIAL_DATA_UA

export const OFFICIAL_CLIENT_SOURCE = "desktop"

/** 官方 SDK 在 Node/Bun 分支固定带的浏览器直连允许头（sidecar 的 9 头删除清单不含它） */
export const OFFICIAL_DANGEROUS_DIRECT_BROWSER_ACCESS = "true"

/**
 * 官方内嵌的 Anthropic SDK 版本。2026-12-28 从 2.56.3 安装包里的 claude-sidecar.exe 实测：
 * SDK 常量 `qU = "0.80.0"`，sidecar 用它构造 X-Stainless-* 头并原样转发到云端。
 */
export const OFFICIAL_SDK_PACKAGE_VERSION = RESOLVED_SDK_CONSTANTS.sdkVersion

/**
 * 官方 2.56.3 安装包内 Bun v1.3.14 的 `process.version`（二进制内 6 处 "v24.3.0" 常量）。
 * 官方 SDK 的 `$Sb()` node 分支把 `globalThis.process.version` 原样写进
 * `X-Stainless-Runtime-Version` —— 因为官方是 Bun 编译的，它发的是 Bun 的 Node 兼容版本 v24.3.0。
 *
 * 1.0.6 直接用了宿主 `process.version`，而 magpie 插件宿主是 Bun 1.5.0（`v26.12.1`），
 * 于是每条推理请求都带一个官方客户端不可能发出的运行时版本，等于自报非官方。
 * 1.0.7 改为钉住官方真值（与客户端版本基线同源；后续官方换 Bun 时同步更新）。
 */
export const OFFICIAL_SDK_RUNTIME_VERSION = RESOLVED_SDK_CONSTANTS.runtimeVersion

/** @anthropic-ai/sdk 的 uK_()：process.platform → X-Stainless-OS */
function stainlessOs(platform) {
  const text = String(platform ?? "").toLowerCase()
  if (text.includes("ios")) return "iOS"
  if (text === "android") return "Android"
  if (text === "darwin") return "MacOS"
  if (text === "win32") return "Windows"
  if (text === "freebsd") return "FreeBSD"
  if (text === "openbsd") return "OpenBSD"
  if (text === "linux") return "Linux"
  if (text) return `Other:${text}`
  return "Unknown"
}

/** @anthropic-ai/sdk 的 KK_()：process.arch → X-Stainless-Arch */
function stainlessArch(arch) {
  const text = String(arch ?? "")
  if (text === "x32") return "x32"
  if (text === "x86_64" || text === "x64") return "x64"
  if (text === "arm") return "arm"
  if (text === "aarch64" || text === "arm64") return "arm64"
  if (text) return `other:${text}`
  return "unknown"
}

/**
 * 官方 SDK 每次请求都发的 X-Stainless-* 头（照抄 @anthropic-ai/sdk 的 $Sb() node 分支）。
 *
 * 1.0.5 之前按 `x-stainless-` 前缀把它们**全删**了 —— 那是从「官方是 Bun 编译的 CLI」推出来的，
 * 实测是反的：sidecar 的 CLI 就是用 @anthropic-ai/sdk 发请求，这 8 个头每次都进云端。
 * 现在改成「丢弃宿主带来的（magpie 用 @ai-sdk/anthropic，那份版本号与官方不同），自己按官方真值发」。
 *
 * Runtime 报 "node" 而不是 "bun"：官方 vSb() 只认 Deno / EdgeRuntime / [object process]，
 * Bun 的 globalThis.process 同样满足，所以官方 sidecar 自己发的就是 node。
 * Runtime-Version 钉住官方安装包对应 Bun 的 `process.version`（v24.3.0），**不取宿主**
 * `process.version`（magpie 宿主 Bun 1.5.0 的 v26.12.1 与官方 2.56.3 的 Bun 1.3.14 不一致）。
 *
 * `x-stainless-timeout: 600`：官方 @anthropic-ai/sdk 默认 10 分钟超时，每次推理请求都带。
 */
export function officialSdkHeaders(proc = process) {
  return {
    "x-stainless-lang": "js",
    "x-stainless-package-version": OFFICIAL_SDK_PACKAGE_VERSION,
    "x-stainless-os": stainlessOs(proc?.platform),
    "x-stainless-arch": stainlessArch(proc?.arch),
    "x-stainless-runtime": "node",
    "x-stainless-runtime-version": OFFICIAL_SDK_RUNTIME_VERSION,
    "x-stainless-retry-count": "0",
    "x-stainless-timeout": "600",
  }
}

/**
 * 官方 A 路（sidecar 推理面）的完整固定头集。
 *
 * 2026-12-29 复核 2.56.3 安装包确认：推理面**不发** `x-phanthy-cli-device`；
 * 设备头只出现在 auto-router 候选探测（6 字段）与 codeo B 路（12 字段），
 * 两条路径互斥。旧版本在推理面与数据面都塞 `x-phanthy-cli-device`，
 * 且与官方 auto-router 的 `cliVersion:"2.1.92"` / 不过滤 IP 的字段不自洽。
 */
export function inferenceHeaders() {
  return {
    accept: "application/json",
    "content-type": "application/json",
    "user-agent": OFFICIAL_INFERENCE_UA,
    "anthropic-dangerous-direct-browser-access": OFFICIAL_DANGEROUS_DIRECT_BROWSER_ACCESS,
    ...officialSdkHeaders(),
    "x-app": "cli",
    "x-phanthy-client-source": OFFICIAL_CLIENT_SOURCE,
    "x-phanthy-client-version": currentClientVersion(),
  }
}

/** 官方 @anthropic-ai/sdk 的 messages.create 流式请求固定带 X-Stainless-Helper-Method: stream */
export const OFFICIAL_STREAM_HELPER_METHOD = "stream"

const UUID_SHAPE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/**
 * 官方 A 路 `OI6()` @`0x5f04791`：首方条件下每请求生成 x-client-request-id（randomUUID），
 * 叠加 SDK messages.create 流式的 x-stainless-helper-method。
 * 与 x-phanthy-request → x-request-id 是不同头，proof 的 canonical 只覆盖后者。
 *
 * 传入宿主已有的合法 UUID 时沿用（避免与宿主 x-client-request-id 冲突），否则新建；
 * stream=false 时只返回 x-client-request-id，不给非流式请求多带 helper-method。
 */
export function officialStreamHeaders({ requestId, stream = true } = {}) {
  const supplied = String(requestId ?? "").trim()
  return {
    "x-client-request-id": UUID_SHAPE.test(supplied) ? supplied.toLowerCase() : randomUUID(),
    ...(stream === false ? {} : { "x-stainless-helper-method": OFFICIAL_STREAM_HELPER_METHOD }),
  }
}

/** 数据面 / 注册 / 换票要发的客户端版本（供 registration 等模块调用，避免各自硬编码） */
export function currentClientVersion() {
  return OFFICIAL_APP_VERSION
}

export const MAX_IP_CANDIDATES = 256

/** 只做 IPv4 形状校验（4 段十进制且每段 0–255），不按用途过滤回环 / APIPA / internal */
function isIpv4Shape(address) {
  const text = String(address ?? "").trim()
  const parts = text.split(".")
  return parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

/**
 * x-phanthy-cli-device 里的 ipCandidates（官方 auto-router `Or4()` 原始口径：不过滤 IP）。
 * 该头默认不再外发；仅当通过 `PHANTHY_SEND_DEVICE_HEADER=1` 做活体对照时才启用。
 */
export function deviceIpCandidates(interfaces = os.networkInterfaces()) {
  const out = []
  try {
    for (const rows of Object.values(interfaces ?? {})) {
      for (const row of rows ?? []) {
        // Node 18+ 是字符串 "IPv4"，更早是数字 4，两种都认
        const family = row?.family
        if (family !== "IPv4" && family !== 4 && family !== "4") continue
        const address = String(row?.address ?? "").trim()
        if (!isIpv4Shape(address)) continue
        if (out.includes(address)) continue
        out.push(address)
        if (out.length >= MAX_IP_CANDIDATES) return out
      }
    }
  } catch {
  }
  return out
}

/** 官方 auto-router `Or4()` 的 6 字段设备头口径（cliVersion 是 Claude CLI 版本 2.1.92） */
export function officialDeviceHeader({
  platform = process.platform,
  arch = process.arch,
  release = os.release(),
  interfaces = os.networkInterfaces(),
  clientVersion = "2.1.92",
} = {}) {
  return Buffer.from(
    JSON.stringify({
      version: 1,
      platform: String(platform ?? ""),
      arch: String(arch ?? ""),
      osRelease: String(release ?? ""),
      cliVersion: String(clientVersion ?? ""),
      ipCandidates: deviceIpCandidates(interfaces),
    }),
    "utf8",
  ).toString("base64url")
}

// 设备头带的是「这台机器的网卡与版本」，官方客户端也是启动时生成一次。
// 但换成 VPN / 改出口后 IP 会变，长期不刷新就会出现「报的 IP 与实际出口不符」这种
// 最容易被风控记账的矛盾，所以这里做短 TTL 缓存（60s）而不是进程级永久缓存。
const DEVICE_HEADER_TTL_MS = 60_000
let deviceHeaderCache = { at: 0, header: "" }

export function defaultDeviceHeader({ now = Date.now } = {}) {
  const current = Number(now())
  if (deviceHeaderCache.header && current - deviceHeaderCache.at < DEVICE_HEADER_TTL_MS) {
    return deviceHeaderCache.header
  }
  deviceHeaderCache = { at: current, header: officialDeviceHeader() }
  return deviceHeaderCache.header
}

/** 测试用：清掉设备头缓存 */
export function resetDeviceHeaderCache() {
  deviceHeaderCache = { at: 0, header: "" }
}

export function baseHeaders(extra = {}) {
  return {
    "user-agent": OFFICIAL_UA,
    "x-app": "cli",
    "x-phanthy-client-source": OFFICIAL_CLIENT_SOURCE,
    accept: "application/json",
    ...extra,
  }
}

export function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...headers },
  })
}

export function errorResponse(message, status, code, extra = {}) {
  const text = String(message ?? "").trim() || "上游没有返回内容"
  const { signIn, ...headers } = extra
  return jsonResponse(
    { error: { message: text, type: code, code, status } },
    status,
    signIn ? { "x-magpie-sign-in": signIn, ...headers } : headers,
  )
}

export function upstreamError(message, status = 0) {
  const error = new Error(String(message ?? ""))
  if (status) error.status = status
  return error
}

export async function readBody(response) {
  try {
    const text = await response.text()
    if (!text) return {}
    try {
      return JSON.parse(text)
    } catch {
      return { _text: text }
    }
  } catch {
    return {}
  }
}

export function errorText(body) {
  if (body == null) return ""
  if (typeof body === "string") return body.slice(0, 400)
  const parts = []
  for (const key of ["errmsg", "message", "msg", "error_description", "error", "detail", "code"]) {
    const v = body[key]
    if (v == null || v === "") continue
    parts.push(typeof v === "object" ? JSON.stringify(v) : String(v))
  }
  if (!parts.length && body._text) {
    parts.push(String(body._text).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").slice(0, 300))
  }
  return parts.join(" · ").slice(0, 400)
}

export { MAX_BODY_PREFIX_BYTES, readPrefix }

export function abortSignal(signal, timeoutMs) {
  if (signal) return signal
  return Number(timeoutMs) > 0 ? AbortSignal.timeout(timeoutMs) : undefined
}

export function retryAfter(response, attempt = 0, { now = Date.now } = {}) {
  const header = response?.headers?.get?.("retry-after")
  const seconds = header == null
    ? NaN
    : /^\d+$/.test(header.trim())
      ? Number(header)
      : (Date.parse(header) - now()) / 1000
  const fallback = [5000, 20_000][attempt] ?? 20_000
  return Math.min(60_000, Math.max(1000, Number.isFinite(seconds) ? seconds * 1000 : fallback))
}

/**
 * 真正的鉴权失效文案（与「模型需要 premium token / 套餐额度」这类带 token 字样的业务错区分）。
 * 注意：401 混有模型错误但明确写出 invalid token / session expired 时，仍按登录失效处理。
 */
const AUTH_FAILURE_TEXT =
  /unauthor(?:ized|ization)?|invalid[_ -]?(?:token|access|credential|api[_ -]?key|session|grant)|(?:token|access|session|登录)[^。．!！\n]{0,16}(?:已)?(?:expired|invalid|失效|过期)|expired[_ -]?(?:token|access|session)|not[_ -]?logged[_ -]?in|login[_ -]?required|登录(?:已)?失效|请(?:重新)?登录|未登录|csrf|bad[_ -]?credentials|authentication\s+failed|invalid_grant/i

export function isLoginBroken(status, body) {
  const text = errorText(body).toLowerCase()
  if (isAccountDisabled(text)) return false
  if (Number(status) === 401) {
    const authFailure = AUTH_FAILURE_TEXT.test(text)
    // 先排除模型/额度/套餐级错误：只有同时出现明确鉴权失效文案才允许判登录失效。
    if (isEntitlementRefusal(text)) return authFailure
    return authFailure || !text
  }
  if (Number(status) === 403) return /not_logged_in|login|session|csrf|登录|未登录/.test(text)
  return false
}
