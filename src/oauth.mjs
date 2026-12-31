import { BASE } from "./context.mjs"
import { tokenCodeHeaders, tokenRefreshHeaders } from "./api.mjs"
import { trustedUrlOf } from "./origin.mjs"

export const CLIENT_ID = "phanthy-code-cli"

export const SCOPES = [
  "org:create_api_key",
  "user:profile",
  "user:inference",
  "user:sessions:claude_code",
  "user:mcp_servers",
  "user:file_upload",
]

export const AUTHORIZE_PATH = "/oauth/authorize"

export const TOKEN_PATH = "/oauth/token"

export const CALLBACK_PATH = "/oauth/callback"

export const DEFAULT_EXPIRES_IN = 1800

/** 官方 2.56.3 refresh 续期缺省 `expires_in` 时按 3600s（报告 2.3），换票仍按 1800s（报告 2.2） */
export const DEFAULT_REFRESH_EXPIRES_IN = 3600

/** 官方 2.56.3 `/oauth/token` 实测超时：code 换票 20s，refresh 8s */
export const TOKEN_CODE_TIMEOUT_MS = 20_000
export const TOKEN_REFRESH_TIMEOUT_MS = 8_000

export class OAuthError extends Error {
  constructor(message, { status = 0, code = "", body } = {}) {
    super(message)
    this.name = "OAuthError"
    this.status = status
    this.code = code
    this.body = body
  }
}

function trimmedBase(base) {
  const value = String(base ?? BASE).trim()
  return value.endsWith("/") ? value.slice(0, -1) : value
}

function requiredString(value, name) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${name} 必须是非空字符串`)
  }
  return value
}

export function buildAuthorizeUrl({ base = BASE, redirectUri, state, codeChallenge, scope = SCOPES, extra = {} } = {}) {
  requiredString(redirectUri, "buildAuthorizeUrl: redirectUri")
  requiredString(state, "buildAuthorizeUrl: state")
  requiredString(codeChallenge, "buildAuthorizeUrl: codeChallenge")

  const url = trustedUrlOf(AUTHORIZE_PATH, { base: trimmedBase(base) })
  url.searchParams.set("client_id", CLIENT_ID)
  url.searchParams.set("response_type", "code")
  url.searchParams.set("redirect_uri", redirectUri)
  url.searchParams.set("scope", Array.isArray(scope) ? scope.join(" ") : String(scope))
  url.searchParams.set("code_challenge", codeChallenge)
  url.searchParams.set("code_challenge_method", "S256")
  url.searchParams.set("state", state)
  for (const [key, value] of Object.entries(extra)) {
    if (value !== undefined && value !== null) url.searchParams.set(key, String(value))
  }
  return url.toString()
}

export function authorizationCodeForm({ code, state, codeVerifier, redirectUri } = {}) {
  const form = new URLSearchParams()
  form.set("grant_type", "authorization_code")
  form.set("client_id", CLIENT_ID)
  form.set("code", requiredString(code, "authorizationCodeForm: code"))
  form.set("state", requiredString(state, "authorizationCodeForm: state"))
  form.set("code_verifier", requiredString(codeVerifier, "authorizationCodeForm: codeVerifier"))
  form.set("redirect_uri", requiredString(redirectUri, "authorizationCodeForm: redirectUri"))
  return form
}

export function refreshForm({ refreshToken, scope = SCOPES } = {}) {
  const form = new URLSearchParams()
  form.set("grant_type", "refresh_token")
  form.set("client_id", CLIENT_ID)
  form.set("refresh_token", requiredString(refreshToken, "refreshForm: refreshToken"))
  form.set("scope", Array.isArray(scope) ? scope.join(" ") : String(scope))
  return form
}

/**
 * 官方 2.56.3 的 refresh_token 续期是 JSON，不是 form-urlencoded
 * （claude-sidecar.exe `enr()` 与 phanthy-codeo.exe 均一致）：
 *   Content-Type: application/json / Accept: application/json
 *   {"grant_type":"refresh_token","refresh_token":...,"client_id":"phanthy-code-cli","scope":...}
 * authorization_code 换票才继续用 form-urlencoded。
 */
export function refreshBody({ refreshToken, scope = SCOPES } = {}) {
  return {
    grant_type: "refresh_token",
    refresh_token: requiredString(refreshToken, "refreshBody: refreshToken"),
    client_id: CLIENT_ID,
    scope: Array.isArray(scope) ? scope.join(" ") : String(scope),
  }
}

/**
 * 仅在 authorization_code 模式强制响应含 `refresh_token`；
 * refresh_token 续期官方可能不回新 refresh，此时允许沿用调用方旧的 refresh。
 */
export function parseTokenResponse(body, {
  defaultExpiresIn = DEFAULT_EXPIRES_IN,
  requireRefreshToken = false,
  fallbackRefresh = "",
} = {}) {
  const access = typeof body?.access_token === "string" ? body.access_token.trim() : ""
  if (!access) {
    throw new OAuthError("换票响应里没有 access_token", {
      status: 200,
      code: String(body?.error ?? "missing_access_token"),
      body,
    })
  }
  const refresh = typeof body?.refresh_token === "string" ? body.refresh_token.trim() : ""
  const resolvedRefresh = refresh || String(fallbackRefresh ?? "").trim()
  if (!resolvedRefresh && requireRefreshToken) {
    throw new OAuthError("换票响应里没有 refresh_token，无法自动续期", {
      status: 200,
      code: "missing_refresh_token",
      body,
    })
  }
  const expiresIn = Number(body?.expires_in)
  const ttl = Number.isFinite(expiresIn) && expiresIn > 0 ? expiresIn : defaultExpiresIn
  return {
    access,
    refresh: resolvedRefresh,
    expires: Date.now() + ttl * 1000,
    expiresIn: ttl,
    scope: typeof body?.scope === "string" ? body.scope : "",
  }
}

export async function requestToken({
  base = BASE,
  form,
  body,
  json = false,
  fetchImpl = globalThis.fetch,
  timeoutMs = json ? TOKEN_REFRESH_TIMEOUT_MS : TOKEN_CODE_TIMEOUT_MS,
  signal,
} = {}) {
  if (typeof fetchImpl !== "function") throw new TypeError("requestToken: fetchImpl 必须是函数")
  if (json) {
    if (!body || typeof body !== "object") throw new TypeError("requestToken: json 模式需要 body 对象")
  } else if (!(form instanceof URLSearchParams)) {
    throw new TypeError("requestToken: form 必须是 URLSearchParams")
  }

  const url = trustedUrlOf(TOKEN_PATH, { base: trimmedBase(base) }).toString()
  const timeout = AbortSignal.timeout(timeoutMs)
  const res = await fetchImpl(url, {
    method: "POST",
    // 2.56.3 二进制实测：code 换票仅 Content-Type；refresh 是 Content-Type + Accept；
    // 两条路径都不显式发 user-agent（由调用方 fetch 栈按官方形态处理）。
    headers: json ? tokenRefreshHeaders() : tokenCodeHeaders(),
    body: json ? JSON.stringify(body) : form.toString(),
    redirect: "manual",
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  })

  const text = await res.text()
  let parsed
  try {
    parsed = text ? JSON.parse(text) : {}
  } catch {
    // R10：换票请求体是 form-urlencoded 且带 refresh_token，网关/代理回显原文时片段会进日志与界面，
    // 所以只报形状（content-type + 长度），绝不回显响应体片段。
    const type = String(res.headers?.get?.("content-type") ?? "").split(";")[0].trim()
    const shape = `${type ? type.slice(0, 60) : "未知 content-type"}，${text.length} 字节`
    throw new OAuthError(`换票端点返回的不是 JSON（${shape}）`, {
      status: res.status,
      code: "upstream_error",
    })
  }

  if (!res.ok) {
    const nested = parsed?.error && typeof parsed.error === "object" ? parsed.error : null
    const code = String(nested?.code ?? parsed?.error ?? parsed?.code ?? `http_${res.status}`)
    const detail = String(nested?.message ?? parsed?.error_description ?? parsed?.message ?? "").trim()
    throw new OAuthError(detail || `换票失败（HTTP ${res.status}）`, { status: res.status, code, body: parsed })
  }

  return parsed
}

export async function exchangeAuthorizationCode({
  code,
  state,
  codeVerifier,
  redirectUri,
  base = BASE,
  fetchImpl,
  timeoutMs,
  signal,
} = {}) {
  const body = await requestToken({
    base,
    form: authorizationCodeForm({ code, state, codeVerifier, redirectUri }),
    fetchImpl,
    timeoutMs,
    signal,
  })
  return parseTokenResponse(body, { requireRefreshToken: true })
}

export async function refreshAccessToken({ refreshToken, base = BASE, fetchImpl, timeoutMs, signal } = {}) {
  const body = await requestToken({
    base,
    body: refreshBody({ refreshToken }),
    json: true,
    fetchImpl,
    timeoutMs,
    signal,
  })
  return parseTokenResponse(body, {
    defaultExpiresIn: DEFAULT_REFRESH_EXPIRES_IN,
    fallbackRefresh: refreshToken,
  })
}

export function isCredentialRejected(error) {
  if (!(error instanceof OAuthError)) return false
  const code = String(error.code ?? "").toLowerCase()
  if (code === "invalid_grant" || code === "invalid_client" || code === "unauthorized_client") return true
  if (error.status === 400 || error.status === 401) {
    return /invalid_grant|expired|revoked|invalid_token/i.test(`${code} ${error.message}`)
  }
  return false
}
