import { createPublicKey } from "node:crypto"
import { chmodSync, readdirSync, statSync } from "node:fs"
import { homedir } from "node:os"
import { basename, join } from "node:path"

import { ApiError } from "./api.mjs"
import { PROVIDER } from "./context.mjs"
import { CODES } from "./http.mjs"
import { installationIdFromPublicKey } from "./installation-id.mjs"
import {
  generateEd25519KeyPair,
  importPrivateKey,
  importPublicKey,
  spkiB64Url,
} from "./proof.mjs"
import { cacheDir, fileOf, legacyCacheDir, readJson, readJsonState, removeJson, writeJson } from "./store.mjs"

function cacheDirOf() {
  return cacheDir()
}

const KIND = "device"

export const RECORD_SCHEMA_VERSION = 1

const recordCache = new Map()

function installationStamp(file) {
  try {
    const st = statSync(file)
    return `${st.size}:${st.mtimeMs}`
  } catch {
    return "missing"
  }
}

function requiredString(value, name) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${name} 必须是非空字符串`)
  }
  return value
}

/**
 * 读安装记录文件，把「读不出来」当错误抛出去，绝不当成「没有记录」。
 *
 * SPEC §十九 说「读失败一律当没有」，那条针对的是凭据/缓存：读不到就当没登录，重登一次即可。
 * 设备身份没有这个退路 —— installationId 由 identity 公钥派生，本地是唯一来源；
 * 一旦把 EACCES / EBUSY / EISDIR 当成「没有记录」，上层就会 ensureInstallation 另铸一把身份
 * 并覆盖原文件，这台机器在服务端就变成了另一台设备（§十二 的 desktop_installation_conflict
 * 是账号级终态，24 小时熔断）—— 属于封号类风险，所以这里 fail closed。
 */
function readInstallationFile(file) {
  const state = readJsonState(file)
  if (state.reason !== "unreadable") return state
  const code = String(state.error?.code ?? "IO")
  throw new ApiError(
    `安装记录读不出来：${file}（${code}）。` +
      "文件可能被其他进程临时占用、权限不足，或该路径被占住 —— 这**不是**「没有记录」。" +
      "此时重建身份会换掉本机设备身份并多注册一次，所以本次一个字都没写；" +
      "等占用释放或修好权限后重试，不要删这个文件。",
    { status: 502, code: CODES.internalError },
  )
}

export function installationFile(account) {
  return fileOf(KIND, { siteId: PROVIDER, account: requiredString(String(account ?? ""), "installationFile: account") })
}

export function readInstallation(account) {
  if (!account) return null
  const file = installationFile(account)
  const stamp = installationStamp(file)
  const hit = recordCache.get(account)
  if (hit && hit.stamp === stamp) return hit.value
  const state = readInstallationFile(file)
  const value = state.ok ? state.value : null
  if (!value || typeof value !== "object") {
    recordCache.set(account, { stamp, value: null })
    return null
  }
  if (value.schemaVersion !== RECORD_SCHEMA_VERSION) {
    recordCache.set(account, { stamp, value: null })
    return null
  }
  if (!value.installationId || !value.publicKey || !value.privateKey) {
    recordCache.set(account, { stamp, value: null })
    return null
  }
  recordCache.set(account, { stamp, value })
  return value
}

export function findInstallationByScope(scope) {
  const wanted = String(scope ?? "").trim()
  if (!wanted) return null
  const hit = scanInstallations().find(({ value }) => matchesScope(value, wanted))
  return hit ? hit.value : null
}

function scanInstallations() {
  const sample = basename(fileOf(KIND, { siteId: PROVIDER, account: "__x__" }))
  const prefix = sample.slice(0, sample.indexOf("__"))
  const out = []
  const seen = new Set()
  for (const dir of [...new Set([cacheDirOf(), legacyCacheDir()])]) {
    let names = []
    try {
      names = readdirSync(dir).filter((f) => f.startsWith(prefix) && f.endsWith(".json") && !seen.has(f))
    } catch {
      continue
    }
    for (const name of names) {
      seen.add(name)
      const file = join(dir, name)
      const value = readJson(file, null)
      if (!value || typeof value !== "object") continue
      out.push({ file, value })
    }
  }
  return out
}

function matchesScope(value, scope) {
  return (
    String(value?.accountScope ?? "") === scope &&
    Boolean(value?.installationId) &&
    Boolean(value?.publicKey) &&
    Boolean(value?.privateKey)
  )
}

export function adoptInstallationByScope(account, scope) {
  const key = String(account ?? "").trim()
  const wanted = String(scope ?? "").trim()
  if (!key || !wanted) return null
  const target = installationFile(key)
  const candidates = scanInstallations().filter(
    ({ value }) =>
      matchesScope(value, wanted) && (Boolean(value.registeredAt) || Boolean(value.registrationUnavailableAt)),
  )
  if (candidates.length === 0) return null
  candidates.sort((a, b) => Number(Boolean(b.value.registeredAt)) - Number(Boolean(a.value.registeredAt)))
  const hit = candidates[0]
  const { record: normalized } = normalizedKeyMaterial({ ...hit.value, account: key })
  if (hit.file === target) {
    return ensureInstallation({ account: key }).record
  }
  const adopted = saveInstallation(key, normalized)
  const written = readJson(target, null)
  if (!written || written.installationId !== adopted.installationId || written.publicKey !== adopted.publicKey) {
    throw new ApiError(
      `设备记录迁移后没有落盘：${target}（原记录保留在 ${hit.file}，未被删除）`,
      { status: 502, code: CODES.internalError },
    )
  }
  try {
    removeJson(hit.file)
  } catch {
  }
  return adopted
}

export function removeInstallation(account) {
  if (!account) return false
  recordCache.delete(account)
  try {
    removeJson(installationFile(account))
    return true
  } catch {
    return false
  }
}

export function saveInstallation(account, record) {
  const file = installationFile(account)
  const value = { ...record, schemaVersion: RECORD_SCHEMA_VERSION }
  // 写之前先看目标文件：读不出来的文件绝不能被覆盖，否则完好的旧身份被悄悄换掉，
  // 事后也无法判断原来是什么（这是 readInstallation 那条 fail-closed 的最后一道兜底）。
  const current = readJsonState(file)
  if (current.reason === "unreadable") {
    throw new ApiError(
      `安装记录读不出来，拒绝覆盖：${file}（${String(current.error?.code ?? "IO")}）。` +
        "本次没有写入任何东西；先让占用释放或修好权限再重试。",
      { status: 502, code: CODES.internalError },
    )
  }
  if (!writeJson(file, value)) {
    throw new ApiError(
      `安装记录写不进去：${file}（磁盘满 / 权限不足 / 路径不可写）。` +
        "本机设备身份没有保存成功，清理该目录后重试；本次没有把任何东西当成已保存。",
      { status: 502, code: CODES.internalError },
    )
  }
  try {
    chmodSync(file, 0o600)
  } catch {
  }
  recordCache.set(account, { stamp: installationStamp(file), value })
  return value
}

export function clearInstallation(account) {
  if (!account) return false
  recordCache.delete(account)
  return removeJson(installationFile(account))
}

function missingKeyMaterial(record) {
  const missing = []
  if (!record?.devicePublicKey || !record?.devicePrivateKey) missing.push("device")
  if (!record?.inferencePublicKey || !record?.inferencePrivateKey) missing.push("inference")
  return missing
}

export function createInstallation({ account, now = Date.now } = {}) {
  requiredString(String(account ?? ""), "createInstallation: account")
  const identity = generateEd25519KeyPair()
  const device = generateEd25519KeyPair()
  const inference = generateEd25519KeyPair()
  return {
    schemaVersion: RECORD_SCHEMA_VERSION,
    account,
    installationId: installationIdFromPublicKey(identity.publicKeyB64Url),
    installationIdSource: "public_key",
    publicKey: identity.publicKeyB64Url,
    privateKey: identity.privateKeyB64Url,
    devicePublicKey: device.publicKeyB64Url,
    devicePrivateKey: device.privateKeyB64Url,
    inferencePublicKey: inference.publicKeyB64Url,
    inferencePrivateKey: inference.privateKeyB64Url,
    publicKeyCreatedAt: now(),
    keyMaterialCreatedAt: now(),
    accountScope: "",
    inferenceToken: "",
    registeredAt: 0,
  }
}

function normalizedKeyMaterial(record, { now = Date.now } = {}) {
  if (!record || typeof record !== "object") return { record, changed: false }
  const patch = {}
  const missing = missingKeyMaterial(record)
  if (missing.includes("device")) {
    const pair = generateEd25519KeyPair()
    patch.devicePublicKey = pair.publicKeyB64Url
    patch.devicePrivateKey = pair.privateKeyB64Url
  }
  if (missing.includes("inference")) {
    const pair = generateEd25519KeyPair()
    patch.inferencePublicKey = pair.publicKeyB64Url
    patch.inferencePrivateKey = pair.privateKeyB64Url
  }
  if (missing.length > 0) patch.keyMaterialMigratedAt = now()
  const expectedId = installationIdFromPublicKey(record.publicKey)
  if (record.installationId !== expectedId) {
    patch.installationId = expectedId
    patch.installationIdSource = "public_key"
  }
  if (Object.keys(patch).length === 0) return { record, changed: false }
  return { record: { ...record, ...patch }, changed: true }
}

export function ensureKeyMaterial(account, record, { now = Date.now } = {}) {
  const { record: next, changed } = normalizedKeyMaterial(record, { now })
  return changed ? saveInstallation(account, next) : record
}

export function renewInferenceKey(account, record, { now = Date.now } = {}) {
  requiredString(String(account ?? ""), "renewInferenceKey: account")
  if (!record || typeof record !== "object") throw new TypeError("renewInferenceKey: record 必须是安装记录对象")
  const pair = generateEd25519KeyPair()
  return saveInstallation(account, {
    ...record,
    // identity / device 跨重启不变，只有 inference 每次注册换新（§十二）。旧的一对留在
    // previous* 槽里：注册失败时可以 restoreInferenceKey 换回来，否则盘上是没被登记的新公钥、
    // 服务端签发的票还绑在旧公钥上，isInferenceTokenExpired 会一直为真，推理面全挂。
    previousInferencePublicKey: String(record.inferencePublicKey ?? ""),
    previousInferencePrivateKey: String(record.inferencePrivateKey ?? ""),
    inferencePublicKey: pair.publicKeyB64Url,
    inferencePrivateKey: pair.privateKeyB64Url,
    inferenceKeyAt: now(),
  })
}

/**
 * 撤销一次 renewInferenceKey：把 inference 换回旧的一对，并清掉 previous* 槽（只允许回滚一次，
 * 不给它留来回摆的机会）。没有可回滚的旧钥时原样返回，不写盘。
 */
export function restoreInferenceKey(account, record, { now = Date.now } = {}) {
  requiredString(String(account ?? ""), "restoreInferenceKey: account")
  if (!record || typeof record !== "object") throw new TypeError("restoreInferenceKey: record 必须是安装记录对象")
  const publicKey = String(record.previousInferencePublicKey ?? "")
  const privateKey = String(record.previousInferencePrivateKey ?? "")
  if (!publicKey || !privateKey) return record
  const next = { ...record }
  delete next.previousInferencePublicKey
  delete next.previousInferencePrivateKey
  return saveInstallation(account, {
    ...next,
    inferencePublicKey: publicKey,
    inferencePrivateKey: privateKey,
    inferenceKeyRestoredAt: now(),
  })
}

export function ensureInstallation({ account, accountScope = "", now = Date.now } = {}) {
  const existing = readInstallation(account)
  if (existing) return { record: ensureKeyMaterial(account, existing, { now }), created: false }
  // 本 account 键下没有记录，但同一个账号作用域可能已经有身份了：account 键是 uid（由凭据派生），
  // refresh token 轮换后 uid 会变，此时若直接新建，就会在同一账号下铸出第二把 installationId，
  // 第二条注册必然撞 desktop_installation_conflict（账号级终态）。先按 scope 认领既有身份。
  // 不传 accountScope 时行为与以前完全一致（向后兼容）。
  const scope = String(accountScope ?? "").trim()
  if (scope) {
    const adopted = adoptInstallationByScope(account, scope)
    if (adopted) return { record: adopted, created: false, adopted: true }
    // 同 scope 有身份、但那条还没注册成功（adoptInstallationByScope 只认「已注册」或「已熔断」的记录，
    // 语义不能改）。这时更不能新建：本机还是同一台设备，只是首次注册没走完。把那条身份挪到本
    // account 键下沿用；源文件保留 —— 没注册过的东西不替人删。
    const loose = findInstallationByScope(scope)
    if (loose) {
      const { record: normalized } = normalizedKeyMaterial({ ...loose, account })
      return { record: saveInstallation(account, normalized), created: false, adopted: true }
    }
  }
  const record = createInstallation({ account, now })
  saveInstallation(account, record)
  return { record, created: true }
}

export function identityPrivateKey(record) {
  if (!record?.privateKey) throw new TypeError("identityPrivateKey: 安装记录没有私钥")
  return importPrivateKey(record.privateKey)
}

export function identityPublicKey(record) {
  if (!record?.publicKey) throw new TypeError("identityPublicKey: 安装记录没有公钥")
  return importPublicKey(record.publicKey)
}

export function devicePrivateKey(record) {
  if (!record?.devicePrivateKey) {
    throw new TypeError("devicePrivateKey: 安装记录没有 device 私钥（跑一次 ensureInstallation 补密钥）")
  }
  return importPrivateKey(record.devicePrivateKey)
}

export function devicePublicKey(record) {
  if (!record?.devicePublicKey) {
    throw new TypeError("devicePublicKey: 安装记录没有 device 公钥（跑一次 ensureInstallation 补密钥）")
  }
  return importPublicKey(record.devicePublicKey)
}

export function inferencePrivateKey(record) {
  if (!record?.inferencePrivateKey) {
    throw new TypeError("inferencePrivateKey: 安装记录没有 inference 私钥（跑一次 ensureInstallation 补密钥）")
  }
  return importPrivateKey(record.inferencePrivateKey)
}

export function inferencePublicKey(record) {
  if (!record?.inferencePublicKey) {
    throw new TypeError("inferencePublicKey: 安装记录没有 inference 公钥（跑一次 ensureInstallation 补密钥）")
  }
  return importPublicKey(record.inferencePublicKey)
}

export function publicKeyOfPrivate(privateKey) {
  return spkiB64Url(createPublicKey(privateKey))
}

export function matchesPrivateKey(record) {
  try {
    return publicKeyOfPrivate(identityPrivateKey(record)) === record.publicKey
  } catch {
    return false
  }
}

export function hasDistinctKeys(record) {
  const keys = [record?.publicKey, record?.devicePublicKey, record?.inferencePublicKey].filter(
    (value) => typeof value === "string" && value !== "",
  )
  return keys.length === 3 && new Set(keys).size === 3
}
