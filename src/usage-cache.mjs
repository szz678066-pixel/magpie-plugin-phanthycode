const DEFAULT_TTL_MS = 60_000
const DEFAULT_FAIL_TTL_MS = 5_000
// R7：缓存过期时刻若永远精确等于 ttlMs，额度 / 钱包 / 套餐 / 今日活动几个缓存会在同一个整秒
// 齐刷刷一起重拉，服务端看到的是一台机械钟，和真人打开面板的节奏完全不同。抖动只向下取整
// （effective ∈ [(1-jitter)·ttl, ttl]），任何情况下都不延长数据新鲜期，最坏只是早一点重拉。
const DEFAULT_JITTER = 0.2

function assertNonNegative(name, value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new TypeError(`createUsageCache: ${name} 必须是非负有限数字，收到 ${value}`)
  }
}

function assertJitter(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1) {
    throw new TypeError(`createUsageCache: jitter 必须是 0 到 1 之间的有限数字，收到 ${value}`)
  }
}

function assertKey(key) {
  if (typeof key !== "string" || key.trim() === "") {
    throw new TypeError("usage cache 的 key 必须是非空字符串（用凭据身份，不要用 provider id）")
  }
}

export function createUsageCache({
  ttlMs = DEFAULT_TTL_MS,
  failTtlMs = DEFAULT_FAIL_TTL_MS,
  jitter = DEFAULT_JITTER,
  random = Math.random,
  now = Date.now,
} = {}) {
  assertNonNegative("ttlMs", ttlMs)
  assertNonNegative("failTtlMs", failTtlMs)
  assertJitter(jitter)
  if (typeof random !== "function") throw new TypeError("createUsageCache: random 必须是函数")
  if (typeof now !== "function") throw new TypeError("createUsageCache: now 必须是函数")

  const entries = new Map()
  const failures = new Map()
  const inflight = new Map()

  // 只缩短、不延长：random() 归零时精确等于 ttlMs（ttlMs:0 仍是「每次都重算」）。
  // 失败窗口（failTtlMs）不抖动 —— 它本来就短，缩短只会让坏网关被锤得更频繁。
  function freshFor(ttl) {
    if (!(ttl > 0) || jitter === 0) return ttl
    const r = Number(random())
    const unit = Number.isFinite(r) ? Math.min(1, Math.max(0, r)) : 0
    return Math.floor(ttl * (1 - jitter * unit))
  }

  function sweep() {
    const at = now()
    let removed = 0
    for (const [key, entry] of entries) {
      if (entry.expiresAt <= at) {
        entries.delete(key)
        removed += 1
      }
    }
    for (const [key, failure] of failures) {
      if (failure.expiresAt <= at) {
        failures.delete(key)
        removed += 1
      }
    }
    return removed
  }

  /**
   * readSWR 专用淘汰：只清过期失败记录与过期失败条目，保留过期成功值。
   * SWR 的语义就是「过期成功值继续服务直到后台刷新落地」，若把过期成功条目也清掉，
   * 后续同 key / 其它 key 的 stale 读取会丢失过期值（跨 key 时尤其明显）。
   */
  function sweepStale() {
    const at = now()
    let removed = 0
    for (const [key, failure] of failures) {
      if (failure.expiresAt <= at) {
        failures.delete(key)
        removed += 1
      }
    }
    for (const [key, entry] of entries) {
      if (!entry.ok && entry.expiresAt <= at) {
        entries.delete(key)
        removed += 1
      }
    }
    return removed
  }

  function start(key, compute, { preserveStale = false } = {}) {
    const pending = inflight.get(key)
    if (pending) return pending

    let task = Promise.resolve()
      .then(compute)
      .then(
        (value) => {
          failures.delete(key)
          entries.set(key, { ok: true, value, expiresAt: now() + freshFor(ttlMs) })
          return value
        },
        (error) => {
          if (preserveStale) {
            failures.set(key, { error, expiresAt: now() + failTtlMs })
          } else {
            failures.delete(key)
            entries.set(key, { ok: false, error, expiresAt: now() + failTtlMs })
          }
          throw error
        },
      )
      .finally(() => {
        if (inflight.get(key) === task) inflight.delete(key)
      })
    inflight.set(key, task)
    return task
  }

  return {
    read(key, compute) {
      assertKey(key)
      if (typeof compute !== "function") throw new TypeError("usage cache 的 compute 必须是函数")

      sweep()
      const hit = entries.get(key)
      if (hit && hit.expiresAt > now()) {
        if (hit.ok) return Promise.resolve(hit.value)
        return Promise.reject(hit.error)
      }

      return start(key, compute)
    },

    readSWR(key, compute, { timeoutMs, signal } = {}) {
      assertKey(key)
      if (typeof compute !== "function") throw new TypeError("usage cache 的 compute 必须是函数")
      if (timeoutMs !== undefined) assertNonNegative("readSWR timeoutMs", timeoutMs)
      if (signal !== undefined && (
        typeof signal?.addEventListener !== "function" || typeof signal?.removeEventListener !== "function"
      )) {
        throw new TypeError("usage cache 的 signal 必须是 AbortSignal")
      }

      // 先捕获命中条目，再淘汰过期失败记录：过期成功值作为 stale 保留（SWR 语义），
      // 过期失败记录与过期失败条目一律清掉，避免内存堆积。
      const hit = entries.get(key)
      sweepStale()
      if (hit && hit.expiresAt > now()) {
        if (hit.ok) return Promise.resolve(hit.value)
        return Promise.reject(hit.error)
      }

      const stale = hit?.ok ? hit : undefined
      // 已 abort 时绝不返回过期值：无论有没有 stale 都立即拒绝。
      if (signal?.aborted) {
        return Promise.reject(signal.reason ?? new Error("usage cache 读取已中止"))
      }

      if (stale) {
        const failure = failures.get(key)
        if (failure?.expiresAt > now()) return Promise.resolve(stale.value)
        if (failure) failures.delete(key)
      }

      const task = start(key, compute, { preserveStale: Boolean(stale) })
      if (stale) {
        void task.catch(() => {})
        return Promise.resolve(stale.value)
      }

      if (timeoutMs === undefined && signal === undefined) return task
      return new Promise((resolve, reject) => {
        let timer
        const cleanup = () => {
          if (timer !== undefined) clearTimeout(timer)
          signal?.removeEventListener("abort", onAbort)
        }
        const onAbort = () => {
          cleanup()
          reject(signal.reason ?? new Error("usage cache 读取已中止"))
        }
        signal?.addEventListener("abort", onAbort, { once: true })
        if (timeoutMs !== undefined) {
          timer = setTimeout(() => {
            cleanup()
            const error = new Error(`usage cache 读取超过 ${timeoutMs}ms`)
            error.name = "TimeoutError"
            reject(error)
          }, timeoutMs)
        }
        task.then(
          (value) => {
            cleanup()
            resolve(value)
          },
          (error) => {
            cleanup()
            reject(error)
          },
        )
      })
    },

    clear(key) {
      if (key === undefined) {
        entries.clear()
        failures.clear()
        return
      }
      assertKey(key)
      entries.delete(key)
      failures.delete(key)
    },

    sweep,

    get size() {
      return entries.size
    },

    get pending() {
      return inflight.size
    },
  }
}
