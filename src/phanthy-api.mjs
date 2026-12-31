import {
  ApiError,
  RETRYABLE_STATUS,
  RETRY_BUDGET_MS,
  TIMEOUT,
  headersFor,
  isAbortError,
  read,
  retryDelayOf,
} from "./api.mjs"
import { clockSkewMsOf } from "./clock-skew.mjs"
import { trustedUrlOf } from "./origin.mjs"
import {
  CATALOG_PATH,
  parseCatalog,
} from "./catalog.mjs"
import { DESKTOP_NONCE_BYTES, randomNonce, signCanonical, timestampNow, v1Canonical } from "./proof.mjs"
import { identityPrivateKey, readInstallation } from "./device-key.mjs"
import { REGISTER_PATH, buildRegistrationRequest } from "./registration.mjs"

export const USAGE_PATH = "/api/oauth/usage"

export const USAGE_SUMMARY_PATH = "/api/oauth/usage/summary"

export const PROFILE_PATH = "/api/oauth/profile"

export const WALLET_PATH = "/api/work/rewards"

export const ACTIVITY_SUMMARY_PATH = "/api/oauth/activities/summary"

function urlOf(path) {
  return trustedUrlOf(path).href
}

function sleep(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, Math.max(0, ms))
    if (timer && typeof timer.unref === "function") timer.unref()
  })
}

export async function request({
  path,
  method = "GET",
  auth = {},
  body,
  headers = {},
  sign = null,
  family,
  timeout = TIMEOUT.short,
  fetchImpl = globalThis.fetch,
  signal,
  retries,
  sleep: sleepImpl = sleep,
  clockSkewMs = 0,
} = {}) {
  if (typeof fetchImpl !== "function") throw new TypeError("request: fetchImpl 必须是函数")
  const url = urlOf(path)
  const bodyString = body === undefined ? "" : JSON.stringify(body)
  const verb = String(method ?? "GET").toUpperCase()
  // 签名活动桥只发官方 8 头：显式补 content-type / accept，绝不走 data 的 baseHeaders。
  const headerFamily = family ?? (sign ? "signed" : "data")

  // 只有幂等 GET 才允许有界重试（429/503 + Retry-After ≤ 8s）；计费/写 POST 永不自动重试。
  const maxRetries = verb === "GET" ? Math.max(0, Math.min(2, retries ?? 1)) : 0
  let lastTimestamp = ""
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    // 每次 attempt 重建 headers 并重签：重试绝不复用旧 nonce/timestamp/签名。
    const extra = { ...headers }
    if (sign) {
      const spec = typeof sign === "function" ? sign(attempt) : sign
      const installationId = String(spec?.installationId ?? "").trim()
      if (!installationId) throw new TypeError("request: sign.installationId 必须是非空字符串")
      // sign 工厂可自行提供每轮新值；对象形态在重试时强制生成新 nonce 与严格递增的 timestamp
      // （同毫秒内重试也要换时间戳，避免服务端把两次重试当成同一帧重放）。
      const timestamp = attempt > 0
        ? String(Math.max(Number(timestampNow(Date.now, clockSkewMs)), Number(lastTimestamp || 0) + 1))
        : spec?.timestamp ?? timestampNow(Date.now, clockSkewMs)
      lastTimestamp = timestamp
      const nonce = attempt > 0 ? randomNonce(DESKTOP_NONCE_BYTES) : spec?.nonce ?? randomNonce(DESKTOP_NONCE_BYTES)
      const idempotencyKey = String(spec?.idempotencyKey ?? "")
      const canonical = v1Canonical({
        method,
        upstreamPath: new URL(url).pathname,
        timestamp,
        nonce,
        body: bodyString,
        idempotencyKey,
      })
      extra["x-desktop-installation-id"] = installationId
      extra["x-desktop-timestamp"] = timestamp
      extra["x-desktop-nonce"] = nonce
      extra["x-desktop-signature"] = spec.sign(canonical)
      if (idempotencyKey) extra["idempotency-key"] = idempotencyKey
      extra["content-type"] = extra["content-type"] ?? "application/json"
      extra.accept = extra.accept ?? "application/json"
    }

    const timeoutSignal = AbortSignal.timeout(timeout)
    try {
      const res = await fetchImpl(url, {
        method: verb,
        headers: headersFor(auth, extra, { family: headerFamily }),
        body: bodyString === "" ? undefined : bodyString,
        redirect: "manual",
        signal: signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal,
      })
      return await read(res, url)
    } catch (error) {
      if (isAbortError(error, signal) || attempt >= maxRetries) throw error
      const status = Number(error?.vendorStatus ?? error?.status ?? 0)
      if (!RETRYABLE_STATUS.has(status)) throw error
      const wait = retryDelayOf(error, attempt)
      // 与 api.get 完全一致的退避预算口径：等太久就交给宿主冷却，不自己耗着。
      if (wait > RETRY_BUDGET_MS) throw error
      await sleepImpl(wait)
    }
  }
}

export async function fetchCatalog(auth, { fetchImpl, signal } = {}) {
  const body = await request({
    path: CATALOG_PATH,
    auth,
    fetchImpl,
    signal,
    timeout: TIMEOUT.short,
    family: "catalog",
  })
  return parseCatalog(body)
}

export async function fetchProfile(auth, { fetchImpl, signal } = {}) {
  return request({ path: PROFILE_PATH, auth, fetchImpl, signal, timeout: TIMEOUT.telemetry, family: "profile" })
}

export async function fetchUsage(auth, { fetchImpl, signal } = {}) {
  return request({ path: USAGE_PATH, auth, fetchImpl, signal, timeout: TIMEOUT.short, family: "qrbData" })
}

export async function fetchUsageSummary(auth, { fetchImpl, signal } = {}) {
  return request({
    path: USAGE_SUMMARY_PATH,
    auth,
    fetchImpl,
    signal,
    timeout: TIMEOUT.telemetry,
    family: "usageSummary",
  })
}

export async function fetchWallet(auth, { fetchImpl, signal, limit = 5 } = {}) {
  return request({
    path: `${WALLET_PATH}?limit=${encodeURIComponent(limit)}`,
    auth,
    fetchImpl,
    signal,
    family: "qrbData",
  })
}

/**
 * 直接接受调用方已读的 record（省去二次读盘）；未传时仍兼容按 account 读盘。
 */
export async function requestInferenceToken({
  auth,
  account,
  record: providedRecord,
  fetchImpl,
  signal,
  now = Date.now,
  nonce,
  clockSkewMs = 0,
} = {}) {
  const record = providedRecord ?? readInstallation(account)
  if (!record) throw new ApiError("本机还没有设备安装记录，先完成设备注册", { status: 409, code: "not_implemented" })
  if (!record.accountScope) {
    throw new ApiError("安装记录缺少 accountScope（需要服务端在注册时给出）", {
      status: 409,
      code: "not_implemented",
    })
  }
  if (!record.inferencePublicKey) {
    throw new ApiError("安装记录缺少 inference 公钥（请先修复 / 迁移安装记录以补齐密钥）", {
      status: 409,
      code: "not_implemented",
    })
  }

  const body = { inference_public_key: record.inferencePublicKey }
  const privateKey = identityPrivateKey(record)
  const result = await request({
    path: ACTIVITY_SUMMARY_PATH,
    method: "POST",
    auth,
    body,
    timeout: TIMEOUT.activity,
    fetchImpl,
    signal,
    clockSkewMs,
    sign: {
      installationId: record.installationId,
      idempotencyKey: "",
      timestamp: timestampNow(now, clockSkewMs),
      nonce: nonce ?? randomNonce(DESKTOP_NONCE_BYTES),
      sign: (canonical) => signWith(privateKey, canonical),
    },
  })
  const token = String(result?.desktop_inference_token ?? "").trim()
  if (!token) {
    throw new ApiError("活动汇总响应里没有 desktop_inference_token", {
      status: 502,
      code: "internal_error",
      body: result,
    })
  }
  return {
    token,
    serverTime: result?.server_time ?? "",
    body: result,
    clockSkewMs: clockSkewMsOf({ payload: result, time: result, now }),
  }
}

export async function registerDevice({
  auth,
  record,
  policy,
  sessionKeyPublicKey,
  accountScope,
  fetchImpl = globalThis.fetch,
  signal,
  now = Date.now,
  nonce,
} = {}) {
  if (typeof fetchImpl !== "function") throw new TypeError("registerDevice: fetchImpl 必须是函数")
  const built = buildRegistrationRequest({
    record,
    policy,
    sessionKeyPublicKey,
    accountScope,
    accessToken: String(auth?.access || auth?.token || auth?.key || "").trim(),
    now,
    nonce,
    clockSkewMs: Number(record?.clockSkewMs) || 0,
  })
  const res = await fetchImpl(urlOf(REGISTER_PATH), {
    method: "POST",
    headers: headersFor({}, built.headers, { family: "signed" }),
    body: built.bodyString,
    redirect: "manual",
    signal: signal
      ? AbortSignal.any([signal, AbortSignal.timeout(TIMEOUT.activity)])
      : AbortSignal.timeout(TIMEOUT.activity),
  })
  const body = await read(res, urlOf(REGISTER_PATH))
  return { request: built, response: body }
}

function signWith(privateKey, canonical) {
  return signCanonical(privateKey, canonical)
}
