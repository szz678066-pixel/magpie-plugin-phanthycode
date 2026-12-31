import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
  verify,
} from "node:crypto"

export const DEVICE_PREFIX = "desktop-device-v1"

export const V1_PREFIX = "v1"

export const INFERENCE_PREFIX = "desktop-inference-v2"

export const SIGNATURE_ALGORITHM = "ed25519"

export const LF = "\n"

/**
 * 官方桌面端（2.56.3 的 activityStore bundle：`_()` = base64url(crypto.getRandomValues(new Uint8Array(18)))）
 * 的账号面 nonce 是 18 字节 → 24 个 base64url 字符。
 * 推理面（sidecar `Or4` / `XQ6(24)`）是 24 字节 → 32 字符，两者不要混用。
 */
export const DESKTOP_NONCE_BYTES = 18

export function sha256B64Url(value) {
  const hash = createHash("sha256")
  if (typeof value === "string") hash.update(value, "utf8")
  else if (value instanceof Uint8Array) hash.update(value)
  else hash.update("")
  return hash.digest("base64url")
}

function requiredString(value, name) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${name} 必须是非空字符串`)
  }
  return value
}

function optionalString(value) {
  return value === undefined || value === null ? "" : String(value)
}

export function deviceCanonical({
  accountScope,
  installationId,
  publicKey,
  sessionKeyPublicKey,
  timestamp,
  nonce,
} = {}) {
  const segments = [
    requiredString(accountScope, "deviceCanonical: accountScope"),
    requiredString(installationId, "deviceCanonical: installationId"),
    requiredString(publicKey, "deviceCanonical: publicKey"),
    requiredString(sessionKeyPublicKey, "deviceCanonical: sessionKeyPublicKey"),
    requiredString(String(timestamp ?? ""), "deviceCanonical: timestamp"),
    requiredString(nonce, "deviceCanonical: nonce"),
  ]
  return [DEVICE_PREFIX, ...segments].join(LF)
}

export function v1Canonical({ method, upstreamPath, timestamp, nonce, body = "", idempotencyKey = "" } = {}) {
  const segments = [
    requiredString(method, "v1Canonical: method"),
    requiredString(upstreamPath, "v1Canonical: upstreamPath"),
    requiredString(String(timestamp ?? ""), "v1Canonical: timestamp"),
    requiredString(nonce, "v1Canonical: nonce"),
    sha256B64Url(body ?? ""),
    optionalString(idempotencyKey),
  ]
  return [V1_PREFIX, ...segments].join(LF)
}

export function inferenceCanonical({
  method,
  pathname,
  timestamp,
  nonce,
  body = "",
  authorization,
  inferenceToken,
  requestId,
  sessionId = "",
  expertId = "",
  skillNames = "",
} = {}) {
  const head = [
    requiredString(String(method ?? "").toUpperCase(), "inferenceCanonical: method"),
    requiredString(pathname, "inferenceCanonical: pathname"),
    requiredString(String(timestamp ?? ""), "inferenceCanonical: timestamp"),
    requiredString(nonce, "inferenceCanonical: nonce"),
    sha256B64Url(body ?? ""),
    sha256B64Url(requiredString(authorization, "inferenceCanonical: authorization")),
    sha256B64Url(requiredString(inferenceToken, "inferenceCanonical: inferenceToken")),
    // 官方桥对这一段是 `e.get("x-request-id") ?? ""`：入站没带 x-phanthy-request 时就是空串
    //（1.0.5 及以前这里是 requiredString，宿主没给也硬造一个 UUID 填进去）。
    optionalString(requestId),
  ]
  const tail = [optionalString(sessionId), optionalString(expertId), optionalString(skillNames)]
  return [INFERENCE_PREFIX, ...head, ...tail].join(LF)
}


export function spkiB64Url(publicKey) {
  return publicKey.export({ format: "der", type: "spki" }).toString("base64url")
}

export function exportPrivateKey(privateKey) {
  return privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url")
}

// 私钥导入缓存：identity/device 两把长期不变，inference 每次注册换一把（§十二），
// 长时间跑会不断往里加 —— 必须封顶，否则是条只涨不落的内存曲线。
export const PRIVATE_KEY_CACHE_LIMIT = 32

const privateKeyCache = new Map()

/** 只给测试与诊断用：当前缓存了多少把私钥。 */
export function privateKeyCacheSize() {
  return privateKeyCache.size
}

export function importPrivateKey(encoded) {
  requiredString(encoded, "importPrivateKey: encoded")
  const hit = privateKeyCache.get(encoded)
  if (hit) {
    // 命中后重插到队尾：Map 保持插入序，队首即最久未用，逐出它才能保住常用的三把。
    privateKeyCache.delete(encoded)
    privateKeyCache.set(encoded, hit)
    return hit
  }
  const key = createPrivateKey({ key: Buffer.from(encoded, "base64url"), format: "der", type: "pkcs8" })
  privateKeyCache.set(encoded, key)
  while (privateKeyCache.size > PRIVATE_KEY_CACHE_LIMIT) {
    const oldest = privateKeyCache.keys().next()
    if (oldest.done) break
    privateKeyCache.delete(oldest.value)
  }
  return key
}

export function importPublicKey(encoded) {
  requiredString(encoded, "importPublicKey: encoded")
  return createPublicKey({ key: Buffer.from(encoded, "base64url"), format: "der", type: "spki" })
}

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync(SIGNATURE_ALGORITHM)
  return {
    publicKey,
    privateKey,
    publicKeyB64Url: spkiB64Url(publicKey),
    privateKeyB64Url: exportPrivateKey(privateKey),
  }
}

export function signCanonical(privateKey, canonical) {
  requiredString(canonical, "signCanonical: canonical")
  return sign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64url")
}

export function verifyCanonical(publicKey, canonical, signatureB64Url) {
  try {
    return verify(
      null,
      Buffer.from(String(canonical), "utf8"),
      publicKey,
      Buffer.from(String(signatureB64Url), "base64url"),
    )
  } catch {
    return false
  }
}

export function randomNonce(bytes = 24) {
  if (!Number.isInteger(bytes) || bytes <= 0) throw new TypeError("randomNonce: bytes 必须是正整数")
  return randomBytes(bytes).toString("base64url")
}

export function randomRequestId() {
  return randomUUID()
}

/**
 * 官方 2.56.3 `Iun()` 用 `now - clockSkewMs` 生成证明时间戳；
 * 时钟偏移超容差时服务端会回 `clock_skew`，插件要按同一口径校正。
 */
export function timestampNow(now = Date.now, clockSkewMs = 0) {
  const skew = Number.isFinite(Number(clockSkewMs)) ? Number(clockSkewMs) : 0
  return String(Math.trunc(Number(now()) - skew))
}
