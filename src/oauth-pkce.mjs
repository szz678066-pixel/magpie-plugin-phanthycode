import { createHash, randomBytes } from "node:crypto"
import { createServer } from "node:http"

/** 官方 2.56.3 `Sue=600000`：登录链接 10 分钟有效 */
export const DEFAULT_TIMEOUT_MS = 600_000

/** 官方 `hasRecentSuccess()`：60 秒内刚换过票就复用，避免反复打 authorize */
export const RECENT_LOGIN_SUCCESS_MS = 60_000
const MAX_CODE_LENGTH = 4096

let recentSuccessAt = 0

export function recordLoginSuccess(now = Date.now) {
  recentSuccessAt = Number(now())
}

export function resetRecentLoginSuccess() {
  recentSuccessAt = 0
}

export function hasRecentSuccess(now = Date.now) {
  return recentSuccessAt > 0 && Number(now()) - recentSuccessAt < RECENT_LOGIN_SUCCESS_MS
}

/**
 * 解析官网成功页的 `code#state` 授权码，也兼容整段回调 URL。
 *
 * 官网 `https://code.phanthy.com/oauth/code/success` 在回环回调失败时显示
 * `<code>#<state>`，用户复制粘贴回来后由客户端拆分并校验 state；
 * 官方 sidecar `pj1.submit()` 也是 `trim().split("#")`，且 state 必须等于本次登录的 state。
 */
/**
 * strictState=true（或 parseAuthorizationCodeInputStrict）：传入 expectedState 时必须解析出非空 state
 * 且严格相等，否则抛错；无期望 state 时才允许空 state。
 *
 * 兼容说明：宿主 index.mjs 的 callback(code) 目前仍以裸 code 回填本次 state（见 index.mjs:587），
 * 现有测试大量依赖该路径；因此默认保留裸 code 回填，待宿主与测试同步切到 code#state 后
 * 把 strictState 默认值翻成 true 即可。
 */
export function parseAuthorizationCodeInput(raw, expectedState, { strictState = false } = {}) {
  const text = String(raw ?? "").trim()
  if (!text) throw new Error("授权信息为空：请粘贴浏览器成功页完整的 code#state")
  if (text.length > MAX_CODE_LENGTH * 2) throw new Error("授权信息过长")

  let code = ""
  let state = ""
  if (/^https?:\/\//i.test(text)) {
    let url
    try {
      url = new URL(text)
    } catch {
      throw new Error("授权回调链接格式不正确")
    }
    code = url.searchParams.get("code") ?? ""
    state = url.searchParams.get("state") ?? ""
    if (url.searchParams.get("error")) {
      throw new Error(`OAuth 返回错误：${url.searchParams.get("error")}`)
    }
  } else if (text.includes("#")) {
    const parts = text.split("#")
    if (parts.length !== 2) throw new Error("授权信息格式不对：应为 <code>#<state>")
    code = parts[0].trim()
    state = parts[1].trim()
  } else {
    code = text
  }

  if (!code || code.length > MAX_CODE_LENGTH) throw new Error("授权信息里没有有效 code")
  if (expectedState) {
    if (strictState && !state) {
      throw new Error("授权信息缺少 state：请粘贴浏览器成功页完整的 code#state")
    }
    if (state && state !== expectedState) {
      throw new Error("授权信息里的 state 不属于本次登录（可能复制了上一次成功页），请重新登录")
    }
  }
  return { code, state: state || (strictState ? "" : String(expectedState ?? "")) }
}

export function parseAuthorizationCodeInputStrict(raw, expectedState) {
  return parseAuthorizationCodeInput(raw, expectedState, { strictState: true })
}

export function generatePkce() {
  const verifier = randomBytes(32).toString("base64url")
  const challenge = createHash("sha256").update(verifier).digest("base64url")
  return { verifier, challenge, method: "S256" }
}

export function randomState() {
  return randomBytes(32).toString("base64url")
}

function renderPage(title, body) {
  return (
    `<!doctype html><meta charset="utf-8"><title>${title}</title>` +
    `<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">` +
    `<h2>${title}</h2><p>${body}</p></body>`
  )
}

function abortError(signal) {
  if (signal?.reason instanceof Error) return signal.reason
  return new DOMException("The operation was aborted.", "AbortError")
}

function assertPositiveNumber(value, name) {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new TypeError(`${name} 必须是正数，收到 ${value}`)
  }
}

export async function startLoopback({
  state,
  path = "/oauth/callback",
  timeoutMs = DEFAULT_TIMEOUT_MS,
  signal,
  successHtml,
  failureHtml,
  bridge = null,
} = {}) {
  if (typeof state !== "string" || state.trim() === "") {
    throw new TypeError("startLoopback: state 必须是非空字符串（先用 randomState() 生成）")
  }
  if (typeof path !== "string" || !path.startsWith("/")) {
    throw new TypeError(`startLoopback: path 必须以 / 开头，收到 ${path}`)
  }
  assertPositiveNumber(timeoutMs, "startLoopback: timeoutMs")

  const okPage =
    successHtml ?? renderPage("登录完成", "可以关闭这个窗口，回到 magpie。")
  const failPage =
    failureHtml ?? renderPage("登录未完成", "请回到 magpie 查看错误后重新登录。")

  const page = (value, ctx) => {
    if (typeof value === "function") return String(value(ctx))
    return String(value)
  }

  const bridgePath =
    bridge && typeof bridge.path === "string" && bridge.path.startsWith("/") && bridge.path !== path
      ? bridge.path
      : null
  const bridgePage = bridgePath && typeof bridge.html === "function" ? bridge.html : null
  const bridgeCsp = typeof bridge?.csp === "string" && bridge.csp !== "" ? bridge.csp : undefined

  let server
  let port = 0
  let timer = null
  let settled = null
  const waiters = []

  const cleanup = () => {
    if (timer) {
      clearTimeout(timer)
      timer = null
    }
    signal?.removeEventListener("abort", onAbort)
    try {
      server?.close()
    } catch {}
    try {
      server?.closeIdleConnections?.()
    } catch {}
  }

  const settle = (ok, value) => {
    if (settled) return
    settled = { ok, value }
    cleanup()
    for (const waiter of waiters.splice(0)) {
      if (ok) waiter.resolve(value)
      else waiter.reject(value)
    }
  }

  const onAbort = () => settle(false, abortError(signal))

  server = createServer((req, res) => {
    const reply = (status, text, type = "text/html; charset=utf-8", csp = "default-src 'none'") => {
      if (res.writableEnded) return
      res.writeHead(status, {
        "content-type": type,
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        "content-security-policy": csp,
        connection: "close",
      })
      res.end(text)
    }

    try {
      if (req.method !== "GET") return reply(405, "Method not allowed", "text/plain; charset=utf-8")
      const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`])
      if (!allowedHosts.has(req.headers.host)) return reply(404, "Not found", "text/plain; charset=utf-8")

      const url = new URL(req.url ?? "/", "http://127.0.0.1")

      if (bridgePath && bridgePage && url.pathname === bridgePath) {
        try {
          return reply(200, bridgePage({ done: Boolean(settled?.ok) }), "text/html; charset=utf-8", bridgeCsp)
        } catch (error) {
          return reply(500, `继续授权页渲染失败：${error instanceof Error ? error.message : String(error)}`, "text/plain; charset=utf-8")
        }
      }

      if (url.pathname !== path) return reply(404, "Not found", "text/plain; charset=utf-8")

      const query = Object.fromEntries(url.searchParams)
      const states = url.searchParams.getAll("state")
      if (states.length !== 1 || states[0] !== state) {
        return reply(400, page(failPage, { error: "state_mismatch", query }))
      }

      const error = url.searchParams.get("error")
      if (error) {
        const message = `OAuth 返回错误：${error}${url.searchParams.get("error_description") ? `（${url.searchParams.get("error_description")}）` : ""}`
        reply(400, page(failPage, { error, query }))
        return settle(false, new Error(message))
      }

      const codes = url.searchParams.getAll("code")
      const code = codes[0] ?? ""
      if (codes.length !== 1 || code === "" || code.length > MAX_CODE_LENGTH) {
        reply(400, page(failPage, { error: "invalid_code", query }))
        return settle(false, new Error("OAuth 回调缺少有效 code"))
      }

      reply(200, page(okPage, { code, state: states[0], query }))
      settle(true, { code, state: states[0], query })
    } catch (e) {
      reply(500, page(failPage, { error: "internal_error" }))
      settle(false, e instanceof Error ? e : new Error(String(e)))
    }
  })

  await new Promise((resolve, reject) => {
    let listening = false
    server.on("error", (error) => {
      if (!listening) reject(error)
      else settle(false, error)
    })
    server.listen(0, "127.0.0.1", () => {
      listening = true
      resolve()
    })
  })

  port = server.address().port

  if (signal?.aborted) {
    settle(false, abortError(signal))
  } else {
    signal?.addEventListener("abort", onAbort, { once: true })
    timer = setTimeout(
      () => settle(false, new Error(`OAuth 登录超时（${Math.round(timeoutMs / 1000)} 秒）`)),
      timeoutMs,
    )
    timer.unref?.()
  }

  return {
    redirectUri: `http://127.0.0.1:${port}${path}`,
    bridgeUri: bridgePath ? `http://127.0.0.1:${port}${bridgePath}` : null,
    port,
    wait() {
      if (settled) {
        return settled.ok ? Promise.resolve(settled.value) : Promise.reject(settled.value)
      }
      return new Promise((resolve, reject) => waiters.push({ resolve, reject }))
    },
    close() {
      if (settled) {
        try {
          server?.close()
        } catch {}
        return
      }
      settle(false, new Error("OAuth loopback 已关闭"))
    },
  }
}
