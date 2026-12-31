/**
 * 后台出站预算（2026-12-29 新增）。
 *
 * 官方桌面端只在用户操作与固定心跳时打账号面；插件的 warmDevice / usage 活动行 /
 * 邀请码采集都属于后台自发请求。给每账号加滑动窗口预算，避免长跑时
 * 累积出「真人不会有的后台请求节奏」。只约束后台任务，不约束用户主动对话。
 */

export const DEFAULT_WINDOW_MS = 5 * 60_000
export const DEFAULT_MAX_CALLS = 12

export function createOutboundBudget({ windowMs = DEFAULT_WINDOW_MS, maxCalls = DEFAULT_MAX_CALLS, now = Date.now } = {}) {
  const hits = new Map()
  let lastSweep = Number(now())
  let lastClock = Number(now())

  /**
   * 时钟回拨钳制：系统时间回拨时 clock() 可能返回比已记录时间戳更小的值，
   * 若不钳制，未来时间戳永不过期、预算永不释放。这里把当前时间钳到「不早于上次」，
   * 保证滑动窗口单调推进。
   */
  function clampClock(current) {
    if (current < lastClock) return lastClock
    lastClock = current
    return current
  }

  function sweep(current) {
    if (current - lastSweep < windowMs) return
    for (const [key, times] of hits) {
      const kept = times.filter((at) => current - at < windowMs)
      if (kept.length) hits.set(key, kept)
      else hits.delete(key)
    }
    lastSweep = current
  }

  // 目标 key 的真实滑动窗口裁剪：即使全周期 sweep 尚未到期，也不能拿过期条目占额度。
  function prune(key, current) {
    const times = hits.get(key)
    if (!times) return []
    const kept = times.filter((at) => current - at < windowMs)
    if (kept.length) hits.set(key, kept)
    else hits.delete(key)
    return kept
  }

  return {
    /** 允许一次后台出站则返回 true；超预算返回 false（调用方跳过本次即可） */
    allow(key, { now: clock = now, limit = maxCalls } = {}) {
      const current = clampClock(Number(clock()))
      sweep(current)
      const k = String(key ?? "")
      const times = prune(k, current)
      if (times.length >= limit) return false
      times.push(current)
      hits.set(k, times)
      return true
    },
    remaining(key, { now: clock = now, limit = maxCalls } = {}) {
      const current = clampClock(Number(clock()))
      sweep(current)
      return Math.max(0, limit - prune(String(key ?? ""), current).length)
    },
    clear(key) {
      hits.delete(String(key ?? ""))
    },
    get size() {
      return hits.size
    },
  }
}

/**
 * 进程级全局出站限速（2026-12-30 新增，1.0.11）。
 *
 * 每账号的后台预算（createOutboundBudget）只约束单账号的后台自发请求；跨账号同时
 * 登录 / 换票 / 推理的风暴没有最外层兜底。这里用一个进程级滑动窗口做全局限速：
 * 超限时**等待**到窗口释放再放行（不丢弃、不报错），把突发平滑成官方客户端不会有的
 * 密集脉冲。默认阈值宽松，正常单账号远达不到；等待可被 signal 取消。
 */
export const GLOBAL_WINDOW_MS = 60_000
export const GLOBAL_MAX_CALLS = 600

export function createGlobalRateLimiter({ windowMs = GLOBAL_WINDOW_MS, maxCalls = GLOBAL_MAX_CALLS, now = Date.now } = {}) {
  if (!(windowMs > 0)) throw new TypeError("createGlobalRateLimiter: windowMs 必须是正数")
  if (!(maxCalls > 0)) throw new TypeError("createGlobalRateLimiter: maxCalls 必须是正数")
  if (typeof now !== "function") throw new TypeError("createGlobalRateLimiter: now 必须是函数")

  const times = []
  let lastClock = Number(now())

  function clampClock(current) {
    if (current < lastClock) return lastClock
    lastClock = current
    return current
  }

  // 就地裁剪过期条目，返回保留条数。
  function prune(current) {
    let kept = 0
    for (let i = 0; i < times.length; i += 1) {
      if (current - times[i] < windowMs) times[kept++] = times[i]
    }
    times.length = kept
    return kept
  }

  function abortError() {
    const err = new Error("请求已取消")
    err.name = "AbortError"
    return err
  }

  return {
    /** 获取一次出站额度；超限时等待到窗口释放（可被 signal 取消）。 */
    async wait(signal) {
      for (;;) {
        const current = clampClock(Number(now()))
        if (prune(current) < maxCalls) {
          times.push(current)
          return
        }
        // 超限：等到最早一条滑出窗口再重检，避免空转。
        const waitMs = Math.max(1, windowMs - (current - times[0]) + 1)
        if (signal?.aborted) throw abortError()
        await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort)
            resolve()
          }, waitMs)
          function onAbort() {
            clearTimeout(timer)
            reject(abortError())
          }
          signal?.addEventListener("abort", onAbort, { once: true })
        })
      }
    },

    /** 是否还有额度（不消耗）。 */
    canAcquire() {
      return prune(clampClock(Number(now()))) < maxCalls
    },

    remaining() {
      return Math.max(0, maxCalls - prune(clampClock(Number(now()))))
    },

    get size() {
      return times.length
    },

    get windowMs() {
      return windowMs
    },

    get maxCalls() {
      return maxCalls
    },
  }
}
