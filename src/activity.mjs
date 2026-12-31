import { reconcileCheckin } from "./checkin.mjs"

export const DAILY_CLAIM_PATH = "/api/oauth/activities/daily-login/claim"

export const REWARDS_PATH = "/api/oauth/rewards"

export const REWARDS_DAILY_QUERY = "?type=daily_login"

export const CLAIM_BODY = {}

export const ACTIVITY_TZ_OFFSET_MINUTES = 480

export function dayKeyOf(now = Date.now(), offsetMinutes = ACTIVITY_TZ_OFFSET_MINUTES) {
  const shifted = new Date(Number(now) + Number(offsetMinutes) * 60_000)
  const y = shifted.getUTCFullYear()
  const m = String(shifted.getUTCMonth() + 1).padStart(2, "0")
  const d = String(shifted.getUTCDate()).padStart(2, "0")
  return `${y}-${m}-${d}`
}

export function claimIdempotencyKey(installationId, dayKey) {
  const id = String(installationId ?? "").trim()
  const day = String(dayKey ?? "").trim()
  if (!id) throw new TypeError("claimIdempotencyKey: installationId 必须是非空字符串")
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) throw new TypeError("claimIdempotencyKey: dayKey 必须是 YYYY-MM-DD")
  return `daily:${id}:${day}`
}

export function rewardsPath() {
  return `${REWARDS_PATH}${REWARDS_DAILY_QUERY}`
}

/**
 * 官方 `activityStore` 的签到资格门：
 * `feature_flags.daily_enabled`、`daily.status === "eligible_today"` 与 `reward_status`，
 * 与 `server_date` 一起决定是否应该 POST claim。避免在明显不可领时反复打领取接口。
 */
export function dailyEligibilityOf(rewards, { now = Date.now, offsetMinutes = ACTIVITY_TZ_OFFSET_MINUTES } = {}) {
  const raw = rewards?.raw && typeof rewards.raw === "object" ? rewards.raw : {}
  const daily = raw.daily && typeof raw.daily === "object" ? raw.daily : {}
  const flags = raw.feature_flags && typeof raw.feature_flags === "object" ? raw.feature_flags : {}
  const rewardStatus = String(raw.reward_status ?? "").trim()
  const status = String(daily.status ?? "").trim()
  const serverDate = rewards?.serverDate || (typeof daily.server_date === "string" ? daily.server_date : "")
  if (rewardStatus === "rejected") {
    return { eligible: false, reason: "reward_rejected", serverDate }
  }
  if (flags.daily_enabled === false) {
    return { eligible: false, reason: "daily_disabled", serverDate }
  }
  // 未知 status 一律 fail-closed：绝不因为上游改了枚举就默认放行 claim。
  if (status && status !== "eligible_today" && status !== "eligible") {
    return { eligible: false, reason: status, serverDate }
  }
  if (dailyLoginReward(rewards, { now, offsetMinutes })) {
    return { eligible: false, reason: "already_claimed", serverDate }
  }
  return { eligible: true, reason: "", serverDate: serverDate || dayKeyOf(now(), offsetMinutes) }
}

export function readRewards(body) {
  const value = body && typeof body === "object" ? body : {}
  const wallet = value.wallet && typeof value.wallet === "object" ? value.wallet : {}
  // null / undefined / 空串 / 布尔一律视为「未上报」（null），不能变成 0 或 1 参与路由与额度判断。
  const num = (v) =>
    v === null || v === undefined || v === "" || typeof v === "boolean"
      ? null
      : Number.isFinite(Number(v)) ? Number(v) : null
  const campaigns = (Array.isArray(value.campaigns) ? value.campaigns : [])
    .filter((c) => c && typeof c === "object")
    .map((c) => ({
      name: String(c.name ?? c.title ?? c.campaignName ?? "活动").trim() || "活动",
      points: num(c.totalPoints ?? c.total_points ?? c.points) ?? 0,
    }))
  const campaignTotal = campaigns.reduce((sum, c) => sum + c.points, 0)
  const listed = Array.isArray(value.bills) ? value.bills : Array.isArray(value.items) ? value.items : Array.isArray(value.rewards) ? value.rewards : null
  const daily = value.daily && typeof value.daily === "object" ? value.daily : {}
  const serverDate = /^\d{4}-\d{2}-\d{2}$/.test(String(daily.server_date ?? "")) ? String(daily.server_date) : ""
  return {
    availablePoints: num(wallet.availablePoints),
    totalPoints: num(wallet.totalPoints),
    balancePoints: num(wallet.balancePoints),
    campaignTotal,
    campaigns,
    bills: listed,
    serverDate,
    raw: value,
  }
}

export function dailyLoginReward(rewards, { now = Date.now, offsetMinutes = 480 } = {}) {
  const bills = Array.isArray(rewards) ? rewards : Array.isArray(rewards?.bills) ? rewards.bills : []
  if (bills.length === 0) return null
  // 「今天」的口径必须和账单日同源，否则跨 UTC/UTC+8 日界会失配、丢金额。
  // 服务端给了 server_date 就把它当锚（它本身是 UTC 日），账单也按 UTC 日比；
  // 没给 server_date 才回退到活动时区（UTC+8）换日。
  const serverDay = /^\d{4}-\d{2}-\d{2}$/.test(String(rewards?.serverDate ?? "")) ? String(rewards.serverDate) : ""
  const billOffset = serverDay ? 0 : offsetMinutes
  const today = serverDay || dayKeyOf(now(), offsetMinutes)
  for (const bill of bills) {
    if (!bill || typeof bill !== "object") continue
    const reason = String(bill.reasonCode ?? bill.reason_code ?? "")
    if (reason !== "daily_login") continue
    if (String(bill.status ?? "") !== "granted") continue
    const at = bill.grantedAt ?? bill.granted_at ?? ""
    if (!at) continue
    const ms = Date.parse(String(at))
    if (!Number.isFinite(ms)) continue
    if (dayKeyOf(ms, billOffset) === today) return bill
  }
  return null
}

export function dailyLoginStreak(rewards, { now = Date.now, offsetMinutes = 480 } = {}) {
  const bills = Array.isArray(rewards) ? rewards : Array.isArray(rewards?.bills) ? rewards.bills : []
  if (bills.length === 0) return 0

  const days = new Set()
  for (const bill of bills) {
    if (!bill || typeof bill !== "object") continue
    if (String(bill.reasonCode ?? bill.reason_code ?? "") !== "daily_login") continue
    if (String(bill.status ?? "") !== "granted") continue
    const ms = Date.parse(String(bill.grantedAt ?? bill.granted_at ?? ""))
    if (!Number.isFinite(ms)) continue
    days.add(dayKeyOf(ms, offsetMinutes))
  }
  if (days.size === 0) return 0

  const DAY = 86_400_000
  const base = now()
  const from = days.has(dayKeyOf(base, offsetMinutes)) ? 0 : 1
  let streak = 0
  while (days.has(dayKeyOf(base - DAY * (from + streak), offsetMinutes))) streak++
  return streak
}

export function dailyLoginGranted(rewards, options) {
  return dailyLoginReward(rewards, options) !== null
}

export function classifyClaim({ status, body } = {}) {
  const code = String(body?.error?.code ?? body?.code ?? "")
  const message = String(body?.error?.message ?? body?.message ?? "")
  const s = Number(status)
  // HTTP 200 但信封里带明确失败信号 → 不能报 claimed（否则宿主当天不再重试，奖励静默丢失）。
  // 成功信封（{} / success:true / code 0）保持 claimed；失败标志见 skill §8 AC4。
  const businessFailed =
    (s === 200 || s === 201) &&
    (!!code && !/^(0|ok|success|already_claimed)$/i.test(code) ||
     body?.success === false ||
     (body?.successful === false))
  if (businessFailed) return { outcome: "failed", status: s, code, message }
  if (s === 200 || s === 201) return { outcome: "claimed", status: s, code, message }
  if (s === 409) return { outcome: "done", status: s, code, message }
  if (s === 401) return { outcome: "signIn", status: s, code, message }
  if (s === 402) return { outcome: "insufficient", status: s, code, message }
  if (s === 403) return { outcome: "forbidden", status: s, code, message }
  return { outcome: "failed", status: s, code, message }
}

export function createSingleFlight() {
  const inFlight = new Map()
  return {
    run(key, fn) {
      const k = String(key)
      if (inFlight.has(k)) return inFlight.get(k)
      const p = Promise.resolve()
        .then(fn)
        .finally(() => inFlight.delete(k))
      inFlight.set(k, p)
      return p
    },
    get size() {
      return inFlight.size
    },
  }
}

export function createDailyActivity({
  request,
  now = () => Date.now(),
  offsetMinutes = ACTIVITY_TZ_OFFSET_MINUTES,
  flight = createSingleFlight(),
} = {}) {
  if (typeof request !== "function") throw new TypeError("createDailyActivity: request 必须是函数")

  function signOf(installation, idempotencyKey) {
    if (!installation?.installationId) return null
    if (typeof installation.sign !== "function") return null
    return { installationId: String(installation.installationId), sign: installation.sign, idempotencyKey }
  }

  async function status(auth, installation) {
    // 官方 GET /api/oauth/rewards 不带 idempotency-key，canonical 第 7 段为空串。
    const sign = signOf(installation, "")
    if (!sign) return { outcome: "inactive", reason: "device_not_registered", rewards: null }
    try {
      const res = await request({ path: rewardsPath(), method: "GET", auth, sign })
      // HTTP 错误不能被吞成 ok：401/403/5xx 必须如实上报 status，否则调用方会把错误体
      // 当成「未签到且可领」继续发 claim，或把整条活动行静默丢掉。
      if (Number(res.status) >= 400) {
        return {
          outcome: "failed",
          status: Number(res.status),
          reason: "http_error",
          message: String(res.body?.error?.message ?? res.body?.message ?? `HTTP ${res.status}`),
          rewards: null,
        }
      }
      const rewards = readRewards(res.body)
      return { outcome: "ok", rewards, status: res.status }
    } catch (error) {
      return { outcome: "failed", reason: String(error?.code ?? error?.name ?? "error"), message: String(error?.message ?? "") }
    }
  }

  async function claim(auth, installation) {
    if (!installation?.installationId) return { outcome: "inactive", reason: "device_not_registered" }
    const localDayKey = dayKeyOf(now(), offsetMinutes)
    const localSign = signOf(installation, claimIdempotencyKey(installation.installationId, localDayKey))
    if (!localSign) return { outcome: "inactive", reason: "device_not_registered" }

    return flight.run(localSign.idempotencyKey, async () => {
      const before = await status(auth, installation)
      // 内部 before 是唯一资格门：状态读取失败（401/403/5xx）时绝不继续发 claim，
      // 否则错误体会被当成「未签到且可领」。错误走 failed 出口，保留上游 status。
      if (before.outcome !== "ok") {
        return {
          outcome: "failed",
          status: Number(before.status) || 0,
          reason: before.reason || "activity_unavailable",
          message: before.message || "活动状态不可用",
        }
      }
      // 官方 activityStore 资格门（与状态读取同源，只判一次，不再在调用方重复）：
      // reward_status / feature_flags.daily_enabled / daily.status 明确不可领时不发 POST。
      const gate = dailyEligibilityOf(before.rewards, { now, offsetMinutes })
      if (!gate.eligible) {
        if (gate.reason === "already_claimed") {
          const reward = dailyLoginReward(before.rewards, { now, offsetMinutes })
          const credit = Number(reward?.points ?? reward?.credit ?? 0)
          const streak = dailyLoginStreak(before.rewards, { now, offsetMinutes })
          return {
            outcome: "done",
            credit,
            streak,
            dayKey: before.rewards.serverDate || localDayKey,
            message: "今日已签到",
          }
        }
        return { outcome: "failed", message: `签到失败：今日不可领取（${gate.reason}）` }
      }
      const dayKey = before?.rewards?.serverDate || localDayKey
      const sign = dayKey === localDayKey
        ? localSign
        : signOf(installation, claimIdempotencyKey(installation.installationId, dayKey))
      const res = await request({
        path: DAILY_CLAIM_PATH,
        method: "POST",
        auth,
        body: CLAIM_BODY,
        sign,
      }).catch((error) => ({ status: Number(error?.status ?? 0), body: { error: { code: error?.code, message: error?.message } } }))

      const verdict = classifyClaim(res)
      if (verdict.outcome === "signIn") return verdict
      if (verdict.outcome !== "claimed") return { ...verdict, dayKey }

      // R6：上游若在 claim 响应里直接回带 rewards 信封，就把它当 after，省掉一次 GET（三连请求 → 两连）。
      // 只有真带内容（账单 / 钱包 / 服务端日）才算信封；{}、{ok:true} 这类空壳仍要回读一次，
      // 否则刚领到的积分会被算成 0。
      const claimedRewards = readRewards(res.body)
      const claimedUsable =
        Array.isArray(claimedRewards.bills) ||
        claimedRewards.availablePoints !== null ||
        claimedRewards.totalPoints !== null ||
        claimedRewards.balancePoints !== null ||
        claimedRewards.serverDate !== ""
      const after = claimedUsable
        ? { outcome: "ok", rewards: claimedRewards, status: Number(res.status) }
        : await status(auth, installation)
      const beforeBills = before?.rewards?.bills ?? null
      const afterBills = after?.rewards?.bills ?? null
      const walletDelta =
        Number.isFinite(after?.rewards?.availablePoints) && Number.isFinite(before?.rewards?.availablePoints)
          ? Math.max(0, after.rewards.availablePoints - before.rewards.availablePoints)
          : null
      let outcome = "claimed"
      let credit = 0
      let message = ""
      let names = null
      if (afterBills && beforeBills) {
        // 两张账单都在场才算「可核对」的证据：此时以差集为准 —— 有新增记 claimed，无新增记 done。
        // 否则宿主会把「今日已签到」一直显示成刚领到（§9.5② 的 credit=0 就是这种），或者反过来
        // 把没到账记成到账。没有账单证据时绝不降级：上游 200 就是本次调用成功。
        const diff = reconcileCheckin({ before: beforeBills, after: afterBills, pointsOf: (b) => b?.points ?? b?.amount })
        credit = Number.isFinite(diff.credit) ? diff.credit : 0
        message = String(diff.message ?? "")
        names = diff.names ?? null
        if (credit <= 0) {
          // 账单没新增但钱包涨了 ⇒ 奖励确实到账（只是没走 daily_login 账单流），不能降级成 done。
          if (walletDelta > 0) {
            credit = walletDelta
            message = `今日签到 +${credit}`
            names = null
          } else if (diff.outcome === "done") {
            outcome = "done"
          }
        }
      } else if (walletDelta !== null) {
        credit = walletDelta
        message = credit > 0 ? `今日签到 +${credit}` : "已领取"
      } else {
        // 既没有可比对的账单、也没有可比对的余额 ⇒ 没有证据说明这次没领到，保持 claimed。
        message = "已领取（上游未给可核对的账单）"
      }
      return { outcome, dayKey, credit, message, status: verdict.status, ...(names ? { names } : {}) }
    })
  }

  return { status, claim, dayKey: () => dayKeyOf(now(), offsetMinutes) }
}
