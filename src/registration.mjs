import {
  DESKTOP_NONCE_BYTES,
  deviceCanonical,
  randomNonce,
  signCanonical,
  timestampNow,
  v1Canonical,
} from "./proof.mjs"
import { devicePrivateKey, identityPrivateKey } from "./device-key.mjs"
import { currentClientVersion } from "./http.mjs"
import { rawEd25519PublicKey } from "./installation-id.mjs"

export const REGISTER_PATH = "/api/oauth/desktop-installations/register"

export const EDITION = "phanthy_work"

/**
 * 注册 body 的 version 必须跟**官方客户端**走（PROTOCOL-INFERENCE §十二；服务端会把「来源=桌面端」
 * 画像与版本号对照）。这个值只能来自 http.mjs 的现探测结果（环境变量 → 本机官方客户端 PE/plist →
 * 内置基线），registration 里不出现任何字面版本号：插件自己钉死一个落后的小版本，就是画像
 * 不自洽的信号之一（详见 audit-v1.0.5/B-identity.md「版本一致性」）。
 */
export function clientVersion() {
  return String(currentClientVersion())
}

export function idempotencyKeyFor(installationId) {
  if (typeof installationId !== "string" || installationId.trim() === "") {
    throw new TypeError("idempotencyKeyFor: installationId 必须是非空字符串")
  }
  return `register:${installationId}`
}

export function accountScopeFromProfile(body) {
  const uuid = body?.account?.uuid
  if (typeof uuid !== "string" || uuid.trim() === "") {
    throw Object.assign(
      new Error(
        "账号档案里没有 account.uuid：accountScope 只能从这里取，" +
          "不能用 JWT sub / 邮箱 / edition 代替；先确认 GET /api/oauth/profile 的响应形状",
      ),
      { code: "internal_error", status: 502, reason: "account_scope_missing" },
    )
  }
  return uuid
}

export function platformName(platform = process.platform) {
  if (platform === "win32") return "windows"
  if (platform === "darwin") return "macos"
  return "linux"
}

export class DeviceContractPending extends Error {
  constructor(gaps) {
    super(
      `设备注册契约未确认：${gaps.join("；")}。` +
        `三项签名/密钥语义由 policy 显式给出（见 src/production-auth.mjs 的 IDENTITY_POLICY），` +
        `缺字段时插件不猜。`,
    )
    this.name = "DeviceContractPending"
    this.code = "device_contract_pending"
    this.gaps = gaps
  }
}

const SIGNERS = new Set(["identity", "device"])

export function normalizePolicy(policy) {
  if (!policy || typeof policy !== "object") {
    throw new DeviceContractPending([
      "device_signature 用哪把私钥签",
      "x-desktop-signature 用哪把私钥签",
      "device_public_key 是否必须与 public_key 不同",
    ])
  }
  const gaps = []
  if (!SIGNERS.has(policy.bindingSigner)) gaps.push("device_signature 用哪把私钥签")
  if (!SIGNERS.has(policy.headerSigner)) gaps.push("x-desktop-signature 用哪把私钥签")
  if (typeof policy.deviceKeyDistinct !== "boolean") gaps.push("device_public_key 是否必须与 public_key 不同")
  if (gaps.length > 0) throw new DeviceContractPending(gaps)
  return {
    bindingSigner: policy.bindingSigner,
    headerSigner: policy.headerSigner,
    deviceKeyDistinct: policy.deviceKeyDistinct,
  }
}

export function registrationBody({
  publicKey,
  devicePublicKey,
  deviceSignature,
  inferencePublicKey,
  edition = EDITION,
  platform = platformName(),
  version = clientVersion(),
} = {}) {
  for (const [name, value] of Object.entries({ publicKey, devicePublicKey, deviceSignature, inferencePublicKey })) {
    if (typeof value !== "string" || value.trim() === "") {
      throw new TypeError(`registrationBody: ${name} 必须是非空字符串`)
    }
  }
  return {
    public_key: publicKey,
    edition,
    platform,
    version,
    device_public_key: devicePublicKey,
    device_signature: deviceSignature,
    inference_public_key: inferencePublicKey,
  }
}

function signerFor(record, signer) {
  return signer === "device" ? devicePrivateKey(record) : identityPrivateKey(record)
}

/**
 * device canonical 第 5 段必须是 **inference 公钥**（PROTOCOL-INFERENCE §9.3，production-auth
 * 传的就是 record.inferencePublicKey）。deviceCanonical 本身只校验「非空字符串」，传错了也不会报，
 * 于是这里补两条：形状必须是 ed25519 SPKI，且不能复用 identity/device 公钥。
 * 传错钥的后果是服务端把 inference 会话公钥登记成 identity 公钥 —— 之后推理面验签全错，
 * 且 identity 已在服务端种下，属于账号级不可逆状态。
 */
function assertSessionKeyShape(record, sessionKeyPublicKey) {
  try {
    rawEd25519PublicKey(sessionKeyPublicKey)
  } catch {
    throw new TypeError(
      "buildRegistrationRequest: sessionKeyPublicKey 必须是一把 ed25519 SPKI 公钥（base64url）——" +
        "device canonical 第 5 段是 inference 会话公钥，不能是任意字符串",
    )
  }
  const reused = [
    ["public_key（identity）", record.publicKey],
    ["device_public_key", record.devicePublicKey],
  ].find(([, value]) => typeof value === "string" && value !== "" && value === sessionKeyPublicKey)
  if (reused) {
    throw new TypeError(
      `buildRegistrationRequest: sessionKeyPublicKey 与 ${reused[0]} 相同——` +
        "inference 会话密钥必须是独立的一对，不能复用 identity / device 密钥（§十二 三把密钥互不相同）",
    )
  }
}

export function buildRegistrationRequest({
  record,
  policy,
  sessionKeyPublicKey,
  accountScope,
  accessToken,
  now = Date.now,
  nonce,
  autoSign = true,
  clockSkewMs = 0,
} = {}) {
  if (!record?.installationId || !record?.publicKey) {
    throw new TypeError("buildRegistrationRequest: record 缺少 installationId 或 publicKey")
  }
  if (typeof sessionKeyPublicKey !== "string" || sessionKeyPublicKey.trim() === "") {
    throw new TypeError("buildRegistrationRequest: sessionKeyPublicKey 必须是非空字符串（inference 会话公钥）")
  }
  // 没有签名就不要把请求发出去。以前这里在 autoSign:false 时用常量 "SIGNATURE_PENDING"
  // 当签名发给服务端 —— 那既不可能通过验签，又会在服务端算一次注册尝试（绑设备/幂等键/熔断都可能被写）。
  if (autoSign === false) {
    throw new TypeError(
      "buildRegistrationRequest: autoSign:false 不能构造注册请求——" +
        "签不出签名就不要发请求；要预览请求内容请读 canonical 与 body，不要发出去",
    )
  }
  const contract = normalizePolicy(policy)
  const scope = String(accountScope ?? record.accountScope ?? "").trim()
  if (!scope) {
    throw new DeviceContractPending(["accountScope：注册时用哪个作用域（本地无从推断，需服务端给出）"])
  }

  const devicePublicKey = contract.deviceKeyDistinct ? String(record.devicePublicKey ?? "").trim() : record.publicKey
  if (contract.deviceKeyDistinct && !devicePublicKey) {
    throw new DeviceContractPending([
      "device_public_key 需要一把与 public_key 不同的密钥，但安装记录里没有 device 密钥（先跑 ensureInstallation 的密钥迁移）",
    ])
  }
  assertSessionKeyShape(record, sessionKeyPublicKey)

  const timestamp = timestampNow(now, clockSkewMs)
  const nonceValue = nonce ?? randomNonce(DESKTOP_NONCE_BYTES)

  const canonical = deviceCanonical({
    accountScope: scope,
    installationId: record.installationId,
    publicKey: record.publicKey,
    sessionKeyPublicKey,
    timestamp,
    nonce: nonceValue,
  })

  const bindingKey = signerFor(record, contract.bindingSigner)
  const headerKey = signerFor(record, contract.headerSigner)
  const deviceSignature = signCanonical(bindingKey, canonical)

  const body = registrationBody({
    publicKey: record.publicKey,
    devicePublicKey,
    deviceSignature,
    inferencePublicKey: sessionKeyPublicKey,
  })
  const bodyString = JSON.stringify(body)
  const idempotencyKey = idempotencyKeyFor(record.installationId)
  const headerCanonical = v1Canonical({
    method: "POST",
    upstreamPath: REGISTER_PATH,
    timestamp,
    nonce: nonceValue,
    body: bodyString,
    idempotencyKey,
  })
  const headerSignature = signCanonical(headerKey, headerCanonical)

  return {
    body,
    bodyString,
    idempotencyKey,
    timestamp,
    nonce: nonceValue,
    canonical: { device: canonical, header: headerCanonical },
    signature: { device: deviceSignature, header: headerSignature },
    signers: { device: contract.bindingSigner, header: contract.headerSigner },
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      // 缺 accessToken 时绝不写 `authorization: "Bearer "`（违反 api.mjs 的空 Bearer 不变式）。
      ...(String(accessToken ?? "").trim() ? { authorization: `Bearer ${String(accessToken).trim()}` } : {}),
      "x-desktop-installation-id": record.installationId,
      "x-desktop-timestamp": timestamp,
      "x-desktop-nonce": nonceValue,
      "x-desktop-signature": headerSignature,
      "idempotency-key": idempotencyKey,
    },
  }
}
