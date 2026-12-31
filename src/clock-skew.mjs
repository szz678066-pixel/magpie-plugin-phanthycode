/**
 * 服务端给出的时钟偏移（官方 `clockSkewMs`），钳制在 ±5 分钟内，
 * 防止异常值把证明时间戳带偏。api.mjs / production-auth.mjs / phanthy-api.mjs 共享同一口径。
 *
 * 官方 2.56.3 `_k1()` 从响应里的 ISO `server_time` 计算
 * `Date.now() - Date.parse(server_time)`，而不是下发 `clock_skew_ms` 数值；
 * 这里显式数值字段优先（保持既有行为），否则按 ISO / epoch 毫秒解析 `server_time`。
 */
const CLOCK_SKEW_LIMIT_MS = 300_000

function clampSkew(ms) {
  return Number.isFinite(ms)
    ? Math.trunc(Math.max(-CLOCK_SKEW_LIMIT_MS, Math.min(CLOCK_SKEW_LIMIT_MS, ms)))
    : 0
}

function nowMsOf(now) {
  const value = typeof now === "function" ? now() : now
  const n = Number(value)
  return Number.isFinite(n) ? n : Date.now()
}

function serverTimeMsOf(raw) {
  if (raw === undefined || raw === null || raw === "") return NaN
  if (typeof raw === "number") return Number.isFinite(raw) ? raw : NaN
  const text = String(raw).trim()
  if (!text) return NaN
  // 纯数字按 epoch 毫秒处理：Date.parse("1700000000000") 在 V8 里是 NaN
  if (/^-?\d+(?:\.\d+)?$/.test(text)) return Number(text)
  return Date.parse(text)
}

export function clockSkewMsOf({ payload, time, now = Date.now } = {}) {
  for (const raw of [
    payload?.clock_skew_ms,
    payload?.clockSkewMs,
    time?.clock_skew_ms,
    time?.clockSkewMs,
  ]) {
    if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) continue
    const n = Number(raw)
    if (Number.isFinite(n) && Math.abs(n) <= CLOCK_SKEW_LIMIT_MS) return Math.trunc(n)
  }
  const current = nowMsOf(now)
  for (const raw of [
    time?.server_time,
    time?.serverTime,
    payload?.server_time,
    payload?.serverTime,
    typeof time === "string" || typeof time === "number" ? time : undefined,
  ]) {
    const serverMs = serverTimeMsOf(raw)
    if (Number.isFinite(serverMs)) return clampSkew(current - serverMs)
  }
  return 0
}
