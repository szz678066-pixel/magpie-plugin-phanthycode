/**
 * 有界响应体读取（错误路径与信封读取共用的确定上界）。
 * 从 http.mjs 拆出以消除 api.mjs / status.mjs ↔ http.mjs 的循环依赖；
 * http.mjs 仍原样导出 readPrefix，保持向后兼容。
 */

/** 错误路径 / 探测前缀的有界上限（保持既有 64KiB 口径）。 */
export const MAX_BODY_PREFIX_BYTES = 64 * 1024

/**
 * 成功路径（2xx）信封读取的有界上限。
 * 错误路径仍用 64KiB 前缀，但合法大响应（模型目录、账单、档案等）
 * 不能被 64KiB 截断后当成「不是 JSON」。4MiB 是实测合法响应的宽松上界。
 */
export const MAX_SUCCESS_BODY_BYTES = 4 * 1024 * 1024

/**
 * 有界读取并返回截断标记。
 * `truncated=true` 表示读取因触及上限停止、且未观察到流正常结束 ——
 * 调用方据此区分「真的坏 JSON」与「被上限截断」，不能把两者混成 invalid_request。
 */
export async function readPrefixResult(res, limit = MAX_BODY_PREFIX_BYTES, { idleMs = 2000 } = {}) {
  const max = Number(limit)
  if (!res?.body || !Number.isFinite(max) || max <= 0) return { text: "", bytes: 0, truncated: false }
  let reader
  try {
    reader = res.body.getReader()
  } catch {
    return { text: "", bytes: 0, truncated: false }
  }
  const chunks = []
  let total = 0
  let timer = null
  let complete = false
  let overflowed = false
  const wait = Math.max(1, Number(idleMs) || 2000)
  // 空闲看门狗：每轮 read 与一个 idle Promise 竞争，只有真实 chunk 到达才进入下一轮（=续期）。
  // 首字节后 idle 不能让 403 换票探测（或整个推理请求）永久挂死。
  const idle = () => new Promise((resolve) => {
    timer = setTimeout(() => resolve(true), wait)
    if (timer && typeof timer.unref === "function") timer.unref()
  })
  try {
    while (total < max) {
      const raced = await Promise.race([
        reader.read().then((r) => ({ r })),
        idle().then(() => ({ idle: true })),
      ])
      if (timer) { clearTimeout(timer); timer = null }
      if (raced.idle) break
      const { done, value } = raced.r
      if (done) {
        complete = true
        break
      }
      const buf = Buffer.from(value)
      const take = Math.min(buf.length, max - total)
      if (take > 0) chunks.push(buf.subarray(0, take))
      total += take
      if (take < buf.length) {
        // 单个 chunk 就超出剩余预算：正文必然被截断，标记 overflowed 后停止。
        overflowed = true
        break
      }
    }
    // 恰好读到上限且无 overflow 时，多读一次确认流是否已正常结束，
    // 避免把「正好等于上限的完整响应」误判为截断。
    if (!overflowed && !complete && total >= max) {
      const raced = await Promise.race([
        reader.read().then((r) => ({ r })),
        idle().then(() => ({ idle: true })),
      ])
      if (timer) { clearTimeout(timer); timer = null }
      if (!raced.idle && raced.r?.done) complete = true
    }
  } catch {
  } finally {
    if (timer) clearTimeout(timer)
    try {
      void reader.cancel().catch(() => {})
    } catch {}
  }
  const text = Buffer.concat(chunks).toString("utf8")
  return { text, bytes: total, truncated: overflowed || (!complete && total >= max) }
}

/** 兼容既有调用：只返回前缀文本（截断信息走 readPrefixResult）。 */
export async function readPrefix(res, limit = MAX_BODY_PREFIX_BYTES, { idleMs = 2000 } = {}) {
  return (await readPrefixResult(res, limit, { idleMs })).text
}
