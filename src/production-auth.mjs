import { ApiError } from "./api.mjs"
import { clockSkewMsOf } from "./clock-skew.mjs"
import {
  adoptInstallationByScope,
  ensureInstallation,
  renewInferenceKey,
  readInstallation,
  restoreInferenceKey,
  saveInstallation,
} from "./device-key.mjs"
import { accountScopeOf } from "./credential.mjs"
import { CODES } from "./http.mjs"
import { installationIdFromPublicKey } from "./installation-id.mjs"
import { fetchProfile, registerDevice, requestInferenceToken } from "./phanthy-api.mjs"
import { DeviceContractPending, accountScopeFromProfile } from "./registration.mjs"

export { clockSkewMsOf, DeviceContractPending, accountScopeFromProfile }

export const IDENTITY_POLICY = Object.freeze({
  bindingSigner: "device",
  headerSigner: "identity",
  deviceKeyDistinct: true,
})

/** 按账号串行互斥：ensureInstallationReady 与 refreshInferenceToken 共用，避免公钥/票 TOCTOU。 */
const inflight = new Map()

export const REGISTRATION_COOLDOWN_MS = 24 * 60 * 60_000

/** 注册失败（非绑定冲突）的退避：5s 起步、指数到 60s、最多 4 次，避免反复撞注册端点。 */
export const REGISTRATION_BACKOFF_BASE_MS = 5_000
export const REGISTRATION_BACKOFF_MAX_MS = 60_000
export const REGISTRATION_BACKOFF_MAX_ATTEMPTS = 4

export function maskInstallationId(installationId) {
  const text = String(installationId ?? "")
  return text ? `${text.slice(0, 8)}…` : "<none>"
}

export function deviceBindingConflict({ installationIdMasked = "<none>", detail = "" } = {}) {
  return Object.assign(
    new ApiError(
      "设备注册被账号级绑定拒绝：该 installation id 已绑定官方桌面端公钥，服务端不接受第二台设备" +
        `（installationId ${installationIdMasked}）。这不是格式问题，换公式/换公钥都会得到同一条 409；` +
        "推理面在此账号上不可用，数据面（模型目录 / 额度 / 签到只读）不受影响。" +
        (detail ? ` 上游原文：${detail}` : ""),
      { status: 409, code: CODES.deviceBindingConflict },
    ),
    { installationIdMasked, signIn: undefined },
  )
}

export const REGISTER_GATE_ENV = "PHANTHY_ALLOW_DEVICE_REGISTER"

export function isRegistrationAllowed(env = process.env) {
  return String(env?.[REGISTER_GATE_ENV] ?? "").trim() !== "0"
}

export function isRegistrationBlocked(record, now = Date.now) {
  const at = Number(record?.registrationUnavailableAt)
  return Number.isFinite(at) && at > 0 && now() - at < REGISTRATION_COOLDOWN_MS
}

/** 注册失败退避是否仍在窗口内（网络错 / 429 / 5xx 的负缓存，与绑定冲突 409 的 24h 熔断分开）。 */
export function isRegistrationBackoff(record, now = Date.now) {
  const until = Number(record?.registrationBackoffUntil)
  return Number.isFinite(until) && until > 0 && now() < until
}

export function registrationBackoffRemainingMs(record, now = Date.now) {
  const until = Number(record?.registrationBackoffUntil)
  return Number.isFinite(until) && until > now() ? until - now() : 0
}

function computeRegistrationBackoffMs(attempts) {
  const n = Math.max(0, Math.min(REGISTRATION_BACKOFF_MAX_ATTEMPTS, attempts))
  return Math.min(REGISTRATION_BACKOFF_MAX_MS, REGISTRATION_BACKOFF_BASE_MS * 2 ** n)
}

export function inferenceTokenPayload(token) {
  const text = String(token ?? "").trim()
  if (!text) return null
  const parts = text.split(".")
  if (parts.length < 2) return null
  try {
    const value = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"))
    return value && typeof value === "object" && !Array.isArray(value) ? value : null
  } catch {
    return null
  }
}

/** 官方 `xnr=60000`：推理票到期前 60 秒就预换，避免边界 403 */
export const INFERENCE_TOKEN_REFRESH_LEAD_MS = 60_000

const CLOCK_SKEW_LIMIT_MS = 300_000

function safeSkewOf(value) {
  const n = Number(value)
  return Number.isFinite(n) && Math.abs(n) <= CLOCK_SKEW_LIMIT_MS ? Math.trunc(n) : 0
}

function persistedSkewOf(clockSkewMs, body, now) {
  const n = Number(clockSkewMs)
  if (Number.isFinite(n) && Math.abs(n) <= CLOCK_SKEW_LIMIT_MS) return Math.trunc(n)
  return clockSkewMsOf({ payload: body, time: body, now })
}

/**
 * 桌面会话证明自检，对齐官方 `g2i()` / `l4i()` 的 reason 枚举：
 * proof_version_mismatch / key_mismatch / exp_missing / clock_skew / expired / malformed / not_issued。
 */
export function desktopSessionState(record, { now = Date.now, clockSkewMs = 0, serverTime } = {}) {
  const token = String(record?.inferenceToken ?? "").trim()
  if (!token) return { state: "missing", everValid: false, reason: "not_issued" }
  const payload = inferenceTokenPayload(token)
  if (!payload) return { state: "invalid", everValid: false, reason: "malformed" }
  if (payload.proof_version !== 2) return { state: "invalid", everValid: false, reason: "proof_version_mismatch" }
  const expected = String(record?.inferencePublicKey ?? "").trim()
  if (expected && String(payload.inference_public_key ?? "") !== expected) {
    return { state: "invalid", everValid: true, reason: "key_mismatch" }
  }
  const exp = Number(payload.exp)
  if (!Number.isFinite(exp) || exp <= 0) return { state: "invalid", everValid: true, reason: "exp_missing" }
  // 显式入参 > 落盘偏移 > 直接传来的 server_time，保证落盘/回读口径一致
  const explicitSkew = safeSkewOf(clockSkewMs)
  const savedSkew = safeSkewOf(record?.clockSkewMs)
  const skew = explicitSkew !== 0
    ? explicitSkew
    : savedSkew !== 0
      ? savedSkew
      : clockSkewMsOf({ payload, time: serverTime, now })
  const local = Number(typeof now === "function" ? now() : now)
  const expiresAt = exp * 1000
  const current = local - skew
  // 官方 `g2i()` / `l4i()` 以 `Date.now() - Pii.clockSkewMs < n.exp * 1000` 为准：
  // 校正后仍有效才 active；只有靠 skew 校正才未过期则报 clock_skew。
  // 不再在 current 上叠加 ±5min 容差（那是 skew 上限而非服务端宽限），避免误判失效令牌。
  if (expiresAt > current) {
    const reason = skew !== 0 && expiresAt <= local ? "clock_skew" : ""
    return { state: "active", everValid: true, reason, clockSkewMs: skew, expiresAt }
  }
  return { state: "expired", everValid: true, reason: "expired", clockSkewMs: skew, expiresAt }
}

export function isInferenceTokenExpired(
  record,
  { now = Date.now, leadMs = INFERENCE_TOKEN_REFRESH_LEAD_MS } = {},
) {
  const token = String(record?.inferenceToken ?? "").trim()
  if (!token) return true
  const payload = inferenceTokenPayload(token)
  if (!payload) return true
  if (payload.proof_version !== 2) return true
  const expected = String(record?.inferencePublicKey ?? "").trim()
  if (expected && String(payload.inference_public_key ?? "") !== expected) return true
  if (!Number.isFinite(Number(payload.exp)) || Number(payload.exp) <= 0) return true
  return Number(payload.exp) * 1000 <= now() + leadMs
}

export function isInstallationReady(record, { now = Date.now } = {}) {
  if (!record?.installationId || !record?.accountScope || !record?.registeredAt || !record?.inferenceToken) {
    return false
  }
  if (isInferenceTokenExpired(record, { now })) return false
  try {
    return record.installationId === installationIdFromPublicKey(record.publicKey)
  } catch {
    return false
  }
}

/**
 * 同一账号的串行互斥入口；内部_unlocked 逻辑不再调用加锁函数，避免重入死锁。
 */
function withAccountLock(key, fn) {
  const running = inflight.get(key)
  if (running) return running
  const task = Promise.resolve().then(fn)
  inflight.set(key, task)
  return task.finally(() => {
    if (inflight.get(key) === task) inflight.delete(key)
  })
}

/**
 * 落盘前重读校验 inferencePublicKey 未变：并发进程若换了新公钥，绝不能用旧 record 覆盖回去。
 */
function assertInferencePublicKeyStable(key, expected, label) {
  if (!expected) return
  const current = readInstallation(key)
  if (!current?.inferencePublicKey || current.inferencePublicKey === expected) return
  throw new ApiError(
    `安装记录的 inference 公钥在${label}期间被其他进程改动，拒绝覆盖新公钥；请重试以重新签名或换票。`,
    { status: 409, code: CODES.concurrencyConflict },
  )
}

function saveIfKeyStable(key, record, label) {
  assertInferencePublicKeyStable(key, record?.inferencePublicKey, label)
  return saveInstallation(key, record)
}

export async function ensureInstallationReady({
  account,
  auth,
  fetchImpl,
  now = Date.now,
  force = false,
  signal,
} = {}) {
  if (typeof account !== "string" || account.trim() === "") {
    throw new ApiError("缺少账号指纹，无法建立设备身份", { status: 400, code: "invalid_request" })
  }
  const key = String(account)
  return withAccountLock(key, () =>
    ensureInstallationReadyUnlocked({ key, auth, fetchImpl, now, force, signal }),
  )
}

async function ensureInstallationReadyUnlocked({ key, auth, fetchImpl, now, force, signal }) {
  let { record } = ensureInstallation({ account: key, now })
  if (!force && isInstallationReady(record)) return record
  const needsRegistration = () => force || !record.registeredAt

  if (!force && !record.registeredAt) {
    const adopted = adoptInstallationByScope(key, accountScopeOf(auth, record))
    if (adopted) {
      record = adopted
      if (isInstallationReady(record)) return record
    }
  }

  if (needsRegistration() && !force && !isRegistrationAllowed()) {
    throw new ApiError(
      "推理面未接通：设备注册被 `PHANTHY_ALLOW_DEVICE_REGISTER=0` 显式关闭了。" +
        "去掉这个环境变量（或设成 1）后重新发一次请求。" +
        "数据面（模型目录 / 额度 / 签到只读）不受影响。",
      { status: 501, code: "not_implemented" },
    )
  }

  if (!record.accountScope) {
    const profile = await fetchProfile(auth, { fetchImpl, signal })
    const scope = accountScopeFromProfile(profile)
    record = saveIfKeyStable(key, { ...record, accountScope: scope }, "账号档案读取")
  }

  if (!force && !record.registeredAt) {
    const adopted = adoptInstallationByScope(key, record.accountScope)
    if (adopted) {
      record = adopted
      if (isInstallationReady(record)) return record
    }
  }

  if (needsRegistration() && !force && isRegistrationBlocked(record, now)) {
    throw deviceBindingConflict({
      installationIdMasked: maskInstallationId(record.installationId),
      detail: String(record.registrationUnavailableMessage ?? ""),
    })
  }

  // 注册失败退避：上一次注册因网络错 / 429 / 5xx 失败后，在退避窗口内不再重打注册端点，
  // 避免反复撞注册形成风暴（绑定冲突 409 走上面的 24h 熔断，不在此列）。
  if (needsRegistration() && !force && isRegistrationBackoff(record, now)) {
    const waitMs = registrationBackoffRemainingMs(record, now)
    throw new ApiError(
      `设备注册刚失败，正在退避：请在约 ${Math.ceil(waitMs / 1000)} 秒后重试，避免反复撞注册端点。`,
      { status: 429, code: CODES.rateLimited },
    )
  }

  if (force || !record.registeredAt) {
    record = renewInferenceKey(key, record, { now })
    try {
      assertInferencePublicKeyStable(key, record.inferencePublicKey, "设备注册")
      const out = await registerDevice({
        auth,
        record,
        policy: IDENTITY_POLICY,
        sessionKeyPublicKey: record.inferencePublicKey,
        accountScope: record.accountScope,
        fetchImpl,
        now,
        signal,
      })
      record = saveIfKeyStable(
        key,
        {
          ...record,
          registeredAt: now(),
          registrationStatus: out?.response?.status ?? 200,
          registrationBackoffUntil: 0,
          registrationBackoffAttempts: 0,
        },
        "设备注册",
      )
    } catch (error) {
      // 注册失败就把 inference 钥换回旧的一对（renewInferenceKey 留在 previous* 槽里）：
      // 否则盘上留着一把服务端从未登记的新公钥，而已签发的票仍绑在旧公钥上，
      // isInferenceTokenExpired 会一直为真 —— 推理面永久 403，且下次注册还要再换一把新钥。
      record = restoreInferenceKey(key, record, { now })
      const code = String(error?.code ?? error?.body?.error?.code ?? "")
      const binding = error?.status === 409 || /desktop_installation_conflict/.test(code)
      if (binding) {
        record = saveIfKeyStable(key, {
          ...record,
          registrationUnavailableAt: now(),
          registrationUnavailableStatus: 409,
          registrationUnavailableCode: "device_binding_conflict",
          registrationUnavailableMessage: String(error?.message ?? "").slice(0, 300),
          installationIdMasked: maskInstallationId(record.installationId),
        }, "注册失败熔断")
        throw deviceBindingConflict({
          installationIdMasked: maskInstallationId(record.installationId),
          detail: String(error?.message ?? ""),
        })
      }
      // 非绑定冲突的注册失败：记录退避，下次请求在窗口内不再重打注册端点，
      // 避免网络抖动时把注册端点锤出风暴。
      const attempts = Number(record.registrationBackoffAttempts ?? 0) + 1
      const backoffMs = computeRegistrationBackoffMs(attempts)
      record = saveIfKeyStable(key, {
        ...record,
        registrationBackoffUntil: now() + backoffMs,
        registrationBackoffAttempts: attempts,
        registrationBackoffLastError: String(error?.message ?? "").slice(0, 200),
      }, "注册失败退避")
      throw error
    }
  }

  if (!record.inferenceToken || force || isInferenceTokenExpired(record, { now })) {
    assertInferencePublicKeyStable(key, record.inferencePublicKey, "推理令牌签发")
    const { token, serverTime, clockSkewMs, body } = await requestInferenceToken({
      auth,
      account: key,
      record,
      fetchImpl,
      now,
      signal,
      clockSkewMs: Number(record?.clockSkewMs) || 0,
    })
    record = saveIfKeyStable(key, {
      ...record,
      inferenceToken: token,
      inferenceTokenAt: now(),
      inferenceTokenServerTime: serverTime ?? "",
      clockSkewMs: persistedSkewOf(clockSkewMs, body, now),
    }, "推理令牌签发")
  }

  return record
}

export async function refreshInferenceToken({
  account,
  auth,
  fetchImpl,
  now = Date.now,
  signal,
} = {}) {
  if (typeof account !== "string" || account.trim() === "") {
    throw new ApiError("缺少账号指纹，无法换推理令牌", { status: 400, code: "invalid_request" })
  }
  const key = String(account)
  return withAccountLock(key, () => refreshInferenceTokenUnlocked({ key, auth, fetchImpl, now, signal }))
}

async function refreshInferenceTokenUnlocked({ key, auth, fetchImpl, now, signal }) {
  const { record } = ensureInstallation({ account: key, now })
  assertInferencePublicKeyStable(key, record.inferencePublicKey, "推理令牌刷新")
  const { token, serverTime, clockSkewMs, body } = await requestInferenceToken({
    auth,
    account: key,
    record,
    fetchImpl,
    now,
    signal,
    clockSkewMs: Number(record?.clockSkewMs) || 0,
  })
  return saveIfKeyStable(key, {
    ...record,
    inferenceToken: token,
    inferenceTokenAt: now(),
    inferenceTokenServerTime: serverTime ?? "",
    clockSkewMs: persistedSkewOf(clockSkewMs, body, now),
  }, "推理令牌刷新")
}

export function _resetInflight() {
  inflight.clear()
}
