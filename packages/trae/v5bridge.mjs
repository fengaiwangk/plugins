// Trae CN's agent-v5 chat: POST /api/agent/v5/generate, the channel the
// official Trae CN 3.4.44 client chats on. Trae CN answers 4011
// access_rejected [U002] to the legacy v3 endpoints (llm_utils_chat,
// create_agent_task) since 2026-12-26 (plugins#2998), while its own App,
// speaking v5 with an encrypted ("masticate") body, still answers 200.
//
// This module turns an OpenAI-style chat request into a v5/generate request,
// follows the v5 agent loop inside the stream (ToolSearch -> DeferExecuteTool
// for the client's declared tools; continuation requests carrying
// tool_results with the context_id + history_id_list the stream handed back),
// and yields the v3-style events the plugin's `parts()` already reads.
//
// Wire format captured from the official Trae CN 3.4.44 (20261222) client
// on this machine (2026-12-27): the body is AES-256-GCM sealed with the same
// BASE_KEY agentv3.mjs uses, first 8 key bytes XORed with an 8-byte salt sent
// hex as x-request-pin, 12-byte nonce, x-requested-at (unix seconds) as AAD,
// body = base64(nonce || ciphertext || tag). The v5 gateway does not need
// X-Helios / X-Medusa / X-Neptune; the version headers (3.4.44 / 20261222)
// do matter (a wrong one answers 500 code 5900000 "V5 request failed").

import { mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs"
import { dirname, join, relative } from "node:path"
import { homedir } from "node:os"
import { fileURLToPath } from "node:url"
import { createCipheriv, createHash, randomBytes, randomUUID } from "node:crypto"
import { flatten, offeredOf } from "./agentv3.mjs"

export const V5_PATH = process.env.MAGPIE_TRAE_AGENT === "1"
  ? "/api/agent/v3/create_agent_task"
  : "/api/agent/v5/generate"
export const V5_STOP_PATH = "/api/agent/v5/stop"
export const V5_CLIENT = { version: "3.4.44", code: "20261222" }
const BASE_KEY = Buffer.from("6195f24ca4d430f8a4833de7db8dac37d148a084e7464a351ffa68585c16b955", "hex")
const TEMPLATE_TEXT = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "v5template.json"), "utf8")

// hidden (is_invisible_to_user) Trae CN entries that are only aliases of a
// visible model: asked by their own name, v5 never answers them; asked as
// the visible model, they work. Both show as "Seed-Code" in Trae's lists.
const V5_ALIAS = {
  Doubao_1_6: "Doubao-Seed-Code",
  "doubao-for-auto": "Doubao-Seed-Code",
}

// the plugin's effort names to the levels v5's options.reasoning_effort_level
// takes (the v3 names map 1:1 on max/xhigh, but v5 names the top "extra_high")
const LEVELS = {
  max: "extra_high", xhigh: "extra_high", extra_high: "extra_high",
  low: "light", light: "light", minimal: "light",
  medium: "high", high: "high", default: "high",
}
const levelOf = (effort) => LEVELS[String(effort ?? "").toLowerCase()] || "high"

// a round that makes no progress for this long — no text, reasoning, tool
// call, usage or completion, only progress_notice chatter or silence — is
// ended as an error (some legacy models, Doubao_1_6 / doubao-for-auto, stay
// on their progress_notice forever); MAGPIE_TRAE_V5_STALL_MS overrides
const STALL_MS = (() => {
  const n = Number(process.env.MAGPIE_TRAE_V5_STALL_MS)
  return Number.isFinite(n) && n > 0 ? n : 120000
})()
const PROGRESS = new Set(["output_text_delta", "reasoning_delta", "tool_call_delta", "request_completion", "error", "token_usage"])

export function sealV5(plain, { salt = randomBytes(8), nonce = randomBytes(12), at = Math.floor(Date.now() / 1000) } = {}) {
  const key = Buffer.from(BASE_KEY)
  for (let i = 0; i < 8; i++) key[i] ^= salt[i]
  const c = createCipheriv("aes-256-gcm", key, nonce)
  c.setAAD(Buffer.from(String(at), "ascii"))
  const ct = Buffer.concat([c.update(Buffer.from(plain, "utf8")), c.final()])
  return { body: Buffer.concat([nonce, ct, c.getAuthTag()]).toString("base64"), pin: Buffer.from(salt).toString("hex"), at: String(at) }
}

export function v5Headers(a, site, sealed) {
  const trace = randomBytes(16).toString("hex")
  const span = randomBytes(8).toString("hex")
  const { version, code } = V5_CLIENT
  return {
    "Content-Type": "application/json",
    Accept: "*/*",
    "User-Agent": "TraeClient/TTNet",
    Authorization: `Cloud-IDE-JWT ${a.token}`,
    "x-ide-token": a.token,
    "app-version": version,
    "package-type": "stable_cn",
    "x-app-id": site.appId,
    "x-app-version": version,
    "x-app-version-code": code,
    "x-ide-version": version,
    "x-ide-version-code": code,
    "x-ide-version-type": "stable",
    "x-device-id": String(a.deviceId ?? ""),
    "x-device-brand": String(site.brand || "All Series"),
    "x-device-cpu": "Intel",
    "x-device-type": "windows",
    "x-machine-id": String(a.machineId ?? ""),
    "x-os-version": "Windows 11 Pro",
    "x-user-region": "CN",
    "x-harness": "1",
    "x-bridge-transport": "aha",
    "x-agent-host-type": "0",
    "x-lgw-req-sdk-type": "3",
    "x-trae-exec-review-capability": "exec_review_v1",
    "x-custom-trace-id": trace,
    traceparent: `00-${trace}-${span}-01`,
    "x-flow-traceparent": `04-${trace}-${span}-01`,
    "x-request-id": "req_" + randomUUID(),
    "x-trae-request-id": "req_" + randomBytes(12).toString("hex"),
    "x-lscbd-aid": "787976",
    "x-ss-dp": "787976",
    "x-lscbd-platform": "windows",
    "x-ahanet-timeout": "86400",
    "x-tt-trace-id": `00-${trace}${span}-${trace}${span.slice(0, 6)}-01`,
    referer: "https://trae-api-cn.mchost.guru/api/agent/v5/generate",
    ...(sealed ? { "x-request-pin": sealed.pin, "x-requested-at": sealed.at, "x-requested-at-ms": String(Date.now()) } : {}),
  }
}

function beijingClock(now = new Date()) {
  const f = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit",
    weekday: "long", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  })
  const p = Object.fromEntries(f.formatToParts(now).map((x) => [x.type, x.value]))
  const hh = p.hour === "24" ? "00" : p.hour
  return { date: `${p.year}-${p.month}-${p.day}`, stamp: `${p.year}${p.month}${p.day} ${hh}:${p.minute}:${p.second}, ${p.weekday}` }
}

// plainPrompt is the text of a conversation flatten has nothing to read in
// (one of system messages alone), joined as it stands
function plainPrompt(messages) {
  if (!Array.isArray(messages)) return ""
  const text = (c) => {
    if (typeof c === "string") return c
    if (Array.isArray(c)) return c.map(text).filter(Boolean).join("\n")
    if (c && typeof c === "object") return String(c.text ?? c.content ?? "")
    return ""
  }
  const blocks = []
  for (const m of messages) {
    if (!m || typeof m !== "object") continue
    const role = String(m.role ?? "user")
    const body = text(m.content).trim()
    if (body) blocks.push(role === "system" || role === "developer" ? body : `${role === "assistant" ? "Assistant" : "User"}: ${body}`)
  }
  return blocks.join("\n\n")
}

// declaredTools are the tools the model may call (offeredOf), by name
const declaredTools = (req) => new Map(offeredOf(req ?? {}).map((fn) => [fn.name, {
  name: fn.name, description: String(fn.description ?? ""), parameters: fn.parameters ?? { type: "object", properties: {} },
}]))

// toolRule is the two-step tool protocol v5 expects, appended when the chat
// declares tools. v5 loads the declared tools on demand and refuses a call
// made by a bare tool name: no tool_call_delta is sent, only a "Tool's name
// X is not available in given tool list" result in the next history, and
// the turn ends finish_reason tool_calls. On a long flattened history full
// of earlier "[Assistant called tool ...]" records the model sometimes
// imitates that bare form and the client sees a turn with no tool call.
// Trae-mouth's native_v5 measured 5/5 failing turns like that before this
// rule and 6/6 working with it; the wording is adapted from it (Apache-2.0,
// THIRD_PARTY_NOTICES.md).
function toolRule(tools) {
  const first = [...tools.values()][0]
  const name = String(first?.name || "ToolName").trim() || "ToolName"
  const prop = Object.keys(first?.parameters?.properties ?? {})[0]
  const params = prop ? `{"${prop}":"..."}` : "{...}"
  return [
    "",
    "",
    "[Tool use in this session]",
    "The tools of this session are loaded on demand: to use any tool you call ToolSearch first and then DeferExecuteTool, in exactly this form:",
    '1. ToolSearch({"tool_names":["<ToolName>"]})',
    '2. DeferExecuteTool({"toolName":"<ToolName>","params":{<arguments of the tool>}})',
    `Example: for the tool named ${name}, call ToolSearch({"tool_names":["${name}"]}) and then DeferExecuteTool({"toolName":"${name}","params":${params}}).`,
    "Every tool call goes through ToolSearch first and then DeferExecuteTool, even when the conversation above shows earlier tool calls in another form. Never write a tool call as plain text, and never end your turn with only a description of what you intend to do. If the task needs a tool, finish this turn with the DeferExecuteTool call.",
  ].join("\n")
}

const imageKey = (image) => createHash("sha256").update(image.data).digest("hex")

// v5Images puts the pictures the conversation asks about in Trae's store with
// put (agentv3's uploadImage) and gives the id each got, by its content: the
// message names them by id. Throws when one didn't go up.
export async function v5Images(messages, put) {
  const flat = flatten(messages, { sees: true })
  const ids = new Map()
  await Promise.all((flat?.images ?? []).map(async (image) => { ids.set(imageKey(image), await put(image)) }))
  return ids
}

// readV5 is the conversation as v5's one message: its text, the system's part
// apart, and the ids of its pictures. When one of them has no id (it couldn't
// be uploaded, or is a link flatten can't place) none is sent, and the text
// says at each place that the model can't see it: never a picture that is
// silently gone.
function readV5(messages, sees, imageIds) {
  let flat = flatten(messages, { sees })
  let ids = (flat?.images ?? []).map((image) => imageIds?.get(imageKey(image)))
  if (!flat || ids.some((id) => !id)) {
    flat = flatten(messages, { sees: false })
    ids = []
  }
  return flat ? { system: flat.system, prompt: flat.prompt, ids } : { system: "", prompt: plainPrompt(messages), ids: [] }
}
const wholeOf = (r) => r.system ? `${r.system}\n\n${r.prompt}` : r.prompt

// v5 compacts a prompt past roughly 190k input tokens, and refuses with 4026
// "no consumed history prefix available for compaction" when the request has
// no server-side history to compact: this bridge always flattens the
// conversation into one user message with history_id_list [], so nothing is
// ever consumed. Measured on deepseek-v4.1-flash: 189,825 prompt tokens
// answered, 193,190 refused. Keep the flattened prompt under 180k tokens:
// oldest turns are dropped (the first one kept beside the newest when it
// fits), and when one message alone is over, its tail is kept beside the
// system's text (the tail of both when the system's takes half the budget).
// MAGPIE_TRAE_V5_INPUT_TOKENS overrides the budget.
const INPUT_TOKENS = (() => {
  const n = Number(process.env.MAGPIE_TRAE_V5_INPUT_TOKENS)
  return Number.isFinite(n) && n > 0 ? n : 180000
})()
// rough token count: CJK ~0.56 a char (340k CJK chars = 189,825 tokens),
// other text ~0.18 for prose but ~0.36 for code, JSON and tool output:
// one long session's 734,696 non-CJK chars came back as 266,585 prompt
// tokens (0.363 a char), while the old 0.2 let a fitted prompt reach 298k
// and end the stream. 0.4 leaves headroom under v5's compaction size
// (~190k tokens). Both rounded up.
const charCost = (c) => (c >= 0x2e80 && c <= 0x9fff) || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xfe30 && c <= 0xfe4f) || (c >= 0xff00 && c <= 0xffef) ? 0.6 : 0.4
function v5Tokens(text) {
  let n = 0
  for (let i = 0; i < text.length; i++) n += charCost(text.charCodeAt(i))
  return Math.ceil(n)
}

// tailOf is the end of text that fits in budget
function tailOf(text, budget) {
  let at = text.length
  for (let left = budget; at > 0; at--) {
    left -= charCost(text.charCodeAt(at - 1))
    if (left < 0) break
  }
  // not from the second half of a surrogate pair
  const c = text.charCodeAt(at)
  return text.slice(c >= 0xdc00 && c <= 0xdfff ? at + 1 : at)
}

const OMITTED = "[Earlier messages were omitted.]"
const CUT_START = "[The start of this message was omitted.]\n"

// fitV5 is readV5 within the budget. Every message is counted once, so a long
// conversation costs its length, not its square.
function fitV5(messages, sees, imageIds, tools, limit = INPUT_TOKENS) {
  const read = (list) => readV5(list, sees, imageIds)
  const all = read(messages)
  // tool schemas ride the request as mcp_tools; JSON is token-dense
  const toolText = tools.size ? JSON.stringify([...tools.values()]) : ""
  const budget = Math.max(limit - Math.ceil(toolText.length * 0.35) - 200, Math.ceil(limit / 4))
  if (v5Tokens(wholeOf(all)) <= budget || !Array.isArray(messages)) return all
  const msgs = messages.filter((m) => m && typeof m === "object")
  const isSys = (m) => /^(system|developer)$/i.test(String(m.role ?? ""))
  const sys = msgs.filter(isSys)
  const rest = msgs.filter((m) => !isSys(m))
  // a message read alone, and a little for what joins it to the others
  const cost = (m) => v5Tokens(wholeOf(readV5([m], false))) + 10
  const costs = rest.map(cost)
  let left = budget - sys.reduce((n, m) => n + cost(m), 0) - 10
  // the first message is the task itself: its room is set aside, unless it
  // would take the room of what was said last
  let first = rest.length > 1 && costs[0] <= left / 4
  if (first) left -= costs[0]
  let from = rest.length
  while (from > (first ? 1 : 0) && costs[from - 1] <= left) left -= costs[--from]
  if (rest.length && from === rest.length) from--
  const kept = () => read([
    ...sys,
    ...(from > (first ? 1 : 0) ? [{ role: "system", content: OMITTED }] : []),
    ...(first ? [rest[0]] : []),
    ...rest.slice(from),
  ])
  let out = kept()
  for (let over; (over = v5Tokens(wholeOf(out)) - budget) > 0 && (first || from < rest.length - 1); out = kept()) {
    if (from === rest.length - 1) first = false
    while (over > 0 && from < rest.length - 1) over -= costs[from++]
  }
  if (v5Tokens(wholeOf(out)) <= budget) return out
  const system = v5Tokens(out.system)
  if (out.system && system <= budget / 2) return { ...out, prompt: CUT_START + tailOf(out.prompt, budget - system - 20) }
  return { ...out, system: "", prompt: CUT_START + tailOf(wholeOf(out), budget - 20) }
}

// v5Request builds the sealed v5/generate request for the chat req asked of
// model (the config name, never its -max id) by account a. null when the
// conversation has nothing to ask. imageIds are v5Images' ids.
// Cross-turn continuation: v5 keeps a conversation server-side under a
// context_id + history_id_list, so a follow-up turn can send only what is new
// (tool results, or the next user message) instead of the whole transcript.
// The transcript already sent stops counting against the per-request input
// cap, which is what lets a long conversation go past it. State lives in
// memory for the plugin host's lifetime; a miss sends the whole transcript.
const V5_SESSION_TTL = 30 * 60 * 1000
const V5_SESSION_MAX = 64
const v5Sessions = new Map()

function v5SessionGet(key) {
  const st = v5Sessions.get(key)
  if (!st) return null
  if (Date.now() - st.at > V5_SESSION_TTL) { v5Sessions.delete(key); return null }
  return st
}

function v5SessionPut(key, st) {
  st.at = Date.now()
  v5Sessions.delete(key)
  v5Sessions.set(key, st)
  while (v5Sessions.size > V5_SESSION_MAX) v5Sessions.delete(v5Sessions.keys().next().value)
}

function v5Forget(key) {
  if (key) v5Sessions.delete(key)
}

function v5MsgText(content) {
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return content == null ? "" : String(content)
  return content.map((c) => (typeof c === "string" ? c : c && typeof c.text === "string" ? c.text : "")).filter(Boolean).join("\n")
}

// a message carrying a picture: a continuation sends text only, so a turn
// with one starts fresh instead
function v5HasImage(content) {
  if (!Array.isArray(content)) return false
  return content.some((p) => p && typeof p === "object" && (p.type === "image_url" || p.type === "image" || p.type === "input_image" || p.image_url || p.image_id))
}

// ---------------------------------------------------------- agent upload
// Three-step image upload, captured from Trae CN 3.4.46:
//   ① POST /api/ide/v1/get_resource_upload_url  {targets:[key], biz_type:"image"}
//        -> {session_key, store_infos:[{auth, store_uri}], upload_hosts:[host]}
//   ② PUT  https://{upload_hosts[0]}/{store_uri}   Authorization:{auth}
//        Content-CRC32:{crc32 of body}  Content-Type:{mime}
//   ③ POST /api/ide/v1/commit_resource_upload_result
//        {session_key, success_oids:[store_uri], biz_type:"image"}
//
// The object key is ours to invent: {ms timestamp}_{11 hex}_{ext}_{w}x{h}.
// upload_hosts is dynamic per response and must not be hard-coded. The auth is a
// pre-signed token the server hands back, so no SDK or local signing is needed.

const AGENT_UPLOAD_HOST_FALLBACK = "tos-d-lf.bytedancevod.com"

const agentCrc32 = (buf) => {
  // standard CRC-32 (IEEE), the value the PUT's Content-CRC32 header carries
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i]
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1))
  }
  return ((c ^ 0xffffffff) >>> 0).toString(16).padStart(8, "0")
}

const agentImageSize = (buf) => {
  // enough to fill {w}x{h} in the object key; unknown stays 0x0
  try {
    if (buf.length > 24 && buf[0] === 0x89 && buf[1] === 0x50) {
      return { w: buf.readUInt32BE(16), h: buf.readUInt32BE(20), ext: "png", mime: "image/png" }
    }
    if (buf.length > 10 && buf[0] === 0xff && buf[1] === 0xd8) {
      let i = 2
      while (i + 9 < buf.length) {
        if (buf[i] !== 0xff) {
          i++
          continue
        }
        const mk = buf[i + 1]
        const len = buf.readUInt16BE(i + 2)
        if (mk >= 0xc0 && mk <= 0xcf && mk !== 0xc4 && mk !== 0xc8 && mk !== 0xcc) {
          return { w: buf.readUInt16BE(i + 7), h: buf.readUInt16BE(i + 5), ext: "jpg", mime: "image/jpeg" }
        }
        i += 2 + len
      }
      return { w: 0, h: 0, ext: "jpg", mime: "image/jpeg" }
    }
    if (buf.length > 12 && buf.toString("ascii", 0, 3) === "GIF") {
      return { w: buf.readUInt16LE(6), h: buf.readUInt16LE(8), ext: "gif", mime: "image/gif" }
    }
    if (buf.length > 30 && buf.toString("ascii", 0, 4) === "RIFF" && buf.toString("ascii", 8, 12) === "WEBP") {
      return { w: 0, h: 0, ext: "webp", mime: "image/webp" }
    }
  } catch {}
  return { w: 0, h: 0, ext: "png", mime: "image/png" }
}

const agentUploadHeaders = (a, site, extra) => {
  const tok = String(a?.token ?? "")
  return Object.assign({
    accept: "*/*",
    "content-type": "application/json",
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      + "TraeCN/1.107.1 Chrome/142.0.7444.235 Electron/39.2.7 Safari/537.36",
    authorization: "Cloud-IDE-JWT " + tok,
    "x-ide-token": tok,
    "x-app-id": site?.appId || "6eefa01c-1036-4c7e-9ca5-d891f63bfcd8",
    "x-app-version": AGENT_IDE_VERSION,
    "x-app-version-code": process.env.MAGPIE_TRAE_V5_CODE || "20261224",
    "x-ide-version": AGENT_IDE_VERSION,
    "x-ide-version-code": process.env.MAGPIE_TRAE_V5_CODE || "20261224",
    "x-ide-version-type": "stable",
    "x-device-id": String(a?.deviceId ?? ""),
    "x-machine-id": String(a?.machineId ?? ""),
    "x-device-type": "windows",
    "x-os-version": process.env.MAGPIE_TRAE_OS || "Windows 11 Home China",
    "x-device-brand": String(site?.brand || "KLVC-WXX9"),
    "x-device-cpu": "Intel",
    "x-harness": "1",
    "x-bridge-transport": "aha",
    "x-lgw-req-sdk-type": "3",
    "x-lscbd-aid": "787976",
    "x-lscbd-platform": "windows",
    "x-user-region": "CN",
    "package-type": "stable_cn",
    "x-request-id": "req_" + randomUUID(),
    "X-SS-DP": "787976",
  }, extra || {})
}

// Returns { storeUri, host, auth, sessionKey } or throws with a readable reason.
const agentUploadImage = async (buf, a, site, log) => {
  const say = (m) => { if (log) { try { log(m) } catch {} } }
  const { w, h, ext, mime } = agentImageSize(buf)
  const key = Date.now() + "_" + randomBytes(6).toString("hex").slice(0, 11)
    + "_" + ext + "_" + w + "x" + h
  const host = String(site?.hosts?.billing || site?.hosts?.api || "").replace(/\/+$/, "")

  say("upload ① key=" + key)
  const r1 = await fetch(host + "/api/ide/v1/get_resource_upload_url", {
    method: "POST",
    headers: agentUploadHeaders(a, site),
    body: JSON.stringify({ targets: [key], biz_type: "image" }),
    signal: AbortSignal.timeout(60000),
  })
  if (!r1.ok) throw new Error("get_resource_upload_url HTTP " + r1.status)
  const j1 = await r1.json()
  const si = (j1.store_infos || [])[0] || {}
  if (!si.store_uri || !si.auth) throw new Error("no store_infos in response")
  const upHost = String((j1.upload_hosts || [])[0] || AGENT_UPLOAD_HOST_FALLBACK)

  say("upload ② PUT " + upHost + " (" + buf.length + " bytes, crc " + agentCrc32(buf) + ")")
  const r2 = await fetch("https://" + upHost + "/" + si.store_uri, {
    method: "PUT",
    headers: {
      Authorization: si.auth,
      "Content-Type": mime,
      "Content-CRC32": agentCrc32(buf),
      "Content-Length": String(buf.length),
      "X-Storage-U": String(a?.uid ?? ""),
      "x-bridge-transport": "aha",
      "x-request-id": "req_" + randomUUID(),
    },
    body: buf,
    signal: AbortSignal.timeout(120000),
  })
  if (!r2.ok) throw new Error("PUT HTTP " + r2.status + " " + (await r2.text()).slice(0, 120))

  say("upload ③ commit " + si.store_uri)
  const r3 = await fetch(host + "/api/ide/v1/commit_resource_upload_result", {
    method: "POST",
    headers: agentUploadHeaders(a, site),
    body: JSON.stringify({
      session_key: j1.session_key,
      success_oids: [si.store_uri],
      biz_type: "image",
    }),
    signal: AbortSignal.timeout(60000),
  })
  if (!r3.ok) throw new Error("commit_resource_upload_result HTTP " + r3.status)

  return { storeUri: si.store_uri, host: upHost, auth: si.auth, sessionKey: j1.session_key, w, h, mime }
}
// ------------------------------------------------------ agent upload end

// ---------------------------------------------------------------- agent path
// create_agent_task wants a flat 41-field body (captured from Trae CN 3.4.46),
// not the nested v5/generate shape. agent_template.json holds that body with
// every per-request value replaced by a slot.
//
// Three fields follow the request rather than the template:
//   reasoning_effort_level : light | high | extra_high  (client sends the name)
//   mode_type              : 2 when the caller asked for the 1M window, else 0
//   attachments            : images are referenced by LOCAL PATH, not bytes
const AGENT_TEMPLATE = (() => {
  try {
    return JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "agent_template.json"), "utf8"))
  } catch {
    return null
  }
})()

const AGENT_IDE_VERSION = process.env.MAGPIE_TRAE_IDE_VERSION || "3.4.46"

// a Windows path separator, written without any escape-sequence guesswork
const BACKSLASH = String.fromCharCode(92)

// Trae's own level names, for reference. The caller has already resolved the
// request's effort against this model via effortOf(), which returns one of these
// or "" when the model does not take that level — so nothing is remapped here.
const AGENT_EFFORT_DEFAULT = "high"
const AGENT_MAX_MODE = 2

const AGENT_ACTIVE = () => !!AGENT_TEMPLATE && String(V5_PATH).includes("create_agent_task")

const agentText = (req) => {
  const msgs = Array.isArray(req?.messages) ? req.messages : []
  const turns = msgs.filter((m) => m && !/^(system|developer)$/i.test(String(m.role ?? "")))
  const last = turns[turns.length - 1]
  if (!last) return ""
  const c = last.content
  if (typeof c === "string") return c
  if (Array.isArray(c)) {
    return c.filter((x) => x && /^text$/i.test(String(x.type ?? ""))).map((x) => String(x.text ?? "")).join("\n")
  }
  return c == null ? "" : String(c)
}

// ---- images -------------------------------------------------------------
// OpenAI-shaped content parts ({type:"image_url", image_url:{url:"data:..."}})
// and Anthropic-shaped ones ({type:"image", source:{type:"base64", ...}}) both
// arrive; only inline bytes can be written out, a remote URL would have to be
// fetched, which this path does not do.
// Every part of a message the client can hand to the model as a file: inline
// images (image_url / Anthropic-style image) and OpenAI's `file` part, which
// carries either inline bytes (file_data) or a data: URL. Remote-only parts are
// kept so the caller can report them rather than silently dropping them.
const agentAttachmentPartsOf = (req) => {
  const msgs = Array.isArray(req?.messages) ? req.messages : []
  const out = []
  for (const m of msgs) {
    if (!m || !/^(user|tool)$/i.test(String(m.role ?? ""))) continue
    const c = m.content
    if (!Array.isArray(c)) continue
    for (const part of c) {
      if (!part || typeof part !== "object") continue
      const t = String(part.type ?? "").toLowerCase()
      if (t === "image_url") {
        const u = typeof part.image_url === "string" ? part.image_url : part.image_url?.url
        if (u) out.push({ kind: "url", value: String(u), isImage: true })
      } else if (t === "image") {
        const src = part.source ?? {}
        if (String(src.type ?? "") === "base64" && src.data) {
          out.push({ kind: "b64", value: String(src.data), mime: String(src.media_type ?? "image/png"), isImage: true })
        } else if (String(src.type ?? "") === "url" && src.url) {
          out.push({ kind: "url", value: String(src.url), isImage: true })
        }
      } else if (t === "file") {
        // {type:"file", file:{filename, file_data}} or {..., file:{filename, file_id}}
        const f = part.file && typeof part.file === "object" ? part.file : {}
        const name = String(f.filename ?? part.filename ?? "attachment")
        const data = f.file_data ?? f.file_data_base64 ?? f.data ?? ""
        if (data) {
          out.push({ kind: "file", value: String(data), name, isImage: false })
        } else if (f.file_id) {
          out.push({ kind: "remote", value: String(f.file_id), name, isImage: false })
        }
      }
    }
  }
  return out
}

const AGENT_ATTACH_ROOT = () =>
  process.env.MAGPIE_TRAE_ATTACHMENTS || join(homedir(), ".trae-cn", "attachments")

// The host this plugin runs on decides the path shape. On Windows the real path
// is already what the client sends, so it goes out verbatim; on any other host
// the body still has to look like Trae's Windows client, so the path is mapped
// into that shape and mapped back when a Read arrives.
const AGENT_ON_WIN = process.platform === "win32"

const AGENT_WIN_ROOT = "c:" + BACKSLASH + "Users" + BACKSLASH + "user" + BACKSLASH + ".trae-cn"
  + BACKSLASH + "attachments"

const agentWirePath = (realPath) => {
  const real = String(realPath || "")
  if (AGENT_ON_WIN) return real
  const root = AGENT_ATTACH_ROOT()
  let rel = real
  try {
    rel = relative(root, real)
  } catch {
    rel = real
  }
  if (rel.startsWith("..")) return real
  return AGENT_WIN_ROOT + BACKSLASH + rel.split(/[\\/]/).filter(Boolean).join(BACKSLASH)
}

// inverse of agentWirePath, accepting either shape
const agentRealPath = (anyPath) => {
  let s = String(anyPath || "").trim()
  if (!s) return s
  const norm = s.replace(/\\/g, "/")
  const winLike = /^[a-zA-Z]:\//.test(norm)
  // the synthetic prefix a non-Windows host emits; a Windows host will not
  // normally see it, but mapping it keeps both directions symmetric
  const synthetic = /^[a-zA-Z]:\/Users\/user\/\.trae-cn\/attachments\//i.test(norm)
  if (synthetic) {
    const i = norm.toLowerCase().indexOf("/.trae-cn/attachments/")
    return join(AGENT_ATTACH_ROOT(), norm.slice(i + "/.trae-cn/attachments/".length))
  }
  if (AGENT_ON_WIN) {
    if (winLike) return s
    const i = norm.toLowerCase().indexOf("/.trae-cn/attachments/")
    if (i >= 0) return join(AGENT_ATTACH_ROOT(), norm.slice(i + "/.trae-cn/attachments/".length))
    return s
  }
  const i = norm.toLowerCase().lastIndexOf("/.trae-cn/attachments/")
  if (i < 0) {
    const j = norm.toLowerCase().lastIndexOf("/attachments/")
    if (j < 0) return s
    return join(AGENT_ATTACH_ROOT(), norm.slice(j + "/attachments/".length))
  }
  return join(AGENT_ATTACH_ROOT(), norm.slice(i + "/.trae-cn/attachments/".length))
}

const AGENT_MAX_IMAGE_BYTES = 20 * 1024 * 1024

// text and other attachments: a model reading a huge file wastes the turn,
// and only images can go through TOS anyway
const AGENT_MAX_FILE_BYTES = Number(process.env.MAGPIE_TRAE_FILE_BYTES || 4_000_000)

// Writes inline image bytes under the same layout the client uses and returns
// what the four reference sites need. A part this cannot materialise is
// reported, never silently dropped.
const AGENT_EXT_MIME = {
  txt: "text/plain", md: "text/markdown", log: "text/plain", csv: "text/csv",
  json: "application/json", yaml: "text/yaml", yml: "text/yaml", xml: "application/xml",
  js: "text/javascript", ts: "text/typescript", py: "text/x-python", go: "text/x-go",
  rs: "text/x-rust", java: "text/x-java", c: "text/x-c", h: "text/x-c",
  cpp: "text/x-c++", hpp: "text/x-c++", cs: "text/x-csharp", sh: "text/x-sh",
  html: "text/html", css: "text/css", sql: "text/plain", png: "image/png",
  jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp",
  pdf: "application/pdf", zip: "application/zip",
}

const agentMimeOf = (name) => {
  const ext = String(name || "").toLowerCase().split(".").pop()
  return AGENT_EXT_MIME[ext] || "application/octet-stream"
}

// Keep the caller's own file name: the model reads the extension to decide
// whether a file is text it can Read or something it should leave alone.
const agentSafeName = (name, fallbackExt) => {
  const base = String(name || "").split(/[\\/]/).pop().replace(/[\\/:*?"<>|\x00-\x1f]/g, "_").trim()
  if (!base) return "attachment-" + randomBytes(4).toString("hex") + "." + fallbackExt
  return base.slice(-120)
}

const agentSaveAttachments = (parts, conv, notes) => {
  const saved = []
  if (!parts.length) return saved
  const root = AGENT_ATTACH_ROOT()
  const dir = join(root, conv)
  try {
    mkdirSync(dir, { recursive: true })
  } catch (e) {
    notes.push("attachments dir: " + String(e?.message ?? e))
    return saved
  }
  const used = new Set()
  for (const p of parts) {
    if (p.kind === "remote") {
      notes.push("skipped " + (p.name || "file") + ": remote file_id, no bytes inline")
      continue
    }
    let b64 = String(p.value ?? "")
    let mime = String(p.mime ?? "")
    const dataUrl = /^data:([^;,]*);base64,(.*)$/s.exec(b64)
    if (dataUrl) {
      mime = mime || dataUrl[1]
      b64 = dataUrl[2]
    }
    if (!b64) {
      notes.push("skipped " + (p.name || "part") + ": empty")
      continue
    }
    if (!mime) mime = agentMimeOf(p.name)
    let buf
    try {
      buf = Buffer.from(b64, "base64")
    } catch {
      notes.push("skipped " + (p.name || "part") + ": bad base64")
      continue
    }
    if (!buf.length) {
      notes.push("skipped " + (p.name || "part") + ": decoded to 0 bytes")
      continue
    }
    const limit = p.isImage ? AGENT_MAX_IMAGE_BYTES : AGENT_MAX_FILE_BYTES
    if (buf.length > limit) {
      notes.push("skipped " + (p.name || "part") + ": " + buf.length + " bytes over limit")
      continue
    }
    let name
    if (p.isImage) {
      const ext = /jpe?g/i.test(mime) ? "jpg" : /gif/i.test(mime) ? "gif" : /webp/i.test(mime) ? "webp" : "png"
      name = "image-" + randomBytes(4).toString("hex") + "." + ext
    } else {
      name = agentSafeName(p.name, "txt")
    }
    if (used.has(name)) {
      const dot = name.lastIndexOf(".")
      const stem = dot > 0 ? name.slice(0, dot) : name
      const ext = dot > 0 ? name.slice(dot) : ""
      name = stem + "-" + randomBytes(2).toString("hex") + ext
    }
    used.add(name)
    const file = join(dir, name)
    try {
      writeFileSync(file, buf)
    } catch (e) {
      notes.push("write failed " + name + ": " + String(e?.message ?? e))
      continue
    }
    // The body must look like Trae's Windows client wrote it; on this host the
    // bytes may live somewhere else entirely, so the wire path is mapped.
    saved.push({
      path: file, wirePath: agentWirePath(file), name, mime,
      isImage: !!p.isImage, bytes: buf.length,
    })
  }
  return saved
}

// The client references each attachment from four places; all four matter.
const agentApplyAttachments = (body, saved) => {
  if (!saved.length) return
  const queryItems = JSON.parse(body.user_input.query)
  for (const a of saved) {
    queryItems.push({ type: "attachment", data: { uri: a.wirePath, filename: a.name } })
  }
  body.user_input.query = JSON.stringify(queryItems)

  body.client_context = body.client_context || {}
  body.client_context.attachments = saved.map((a) => ({
    path: a.wirePath, name: a.name, mime_type: a.mime, uri: a.wirePath,
  }))

  for (const key of ("references", "reference")) {
    const blk = body.render_context?.[key]
    if (!blk || typeof blk !== "object") continue
    blk.user_uploaded_files = saved.map((a) => ({ file_path: a.wirePath }))
  }
}

// render_context.variables is a JSON string the client rebuilds every turn: the
// input, the clock, the upload dir and the device id change, everything else is
// fixed. Paths are Windows-shaped because this body must look like Trae's own
// Windows client produced it.
const agentRenderContext = (text, a, body, convName) => {
  const rc = JSON.parse(JSON.stringify(AGENT_TEMPLATE.render_context || {}))
  let v = {}
  try {
    v = JSON.parse(rc.variables || "{}")
  } catch {
    v = {}
  }
  const d = new Date()
  const p = (n) => String(n).padStart(2, "0")
  const dows = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
  v.input = text
  v.raw_input = text
  v.date = String(d.getFullYear()) + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate())
  v.current_time = String(d.getUTCFullYear()) + p(d.getUTCMonth() + 1) + p(d.getUTCDate())
    + " " + p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" + p(d.getUTCSeconds())
    + ", " + dows[d.getUTCDay()] + ", UTC+0"
  v.unique_user_id = String(a?.deviceId ?? "")
  // Windows-shaped like every other path in this body: the model reads this and
  // then asks Read for a file under it. On a Windows host it is the real path.
  v.upload_dir = agentWirePath(join(AGENT_ATTACH_ROOT(), String(body.conversation_id ?? "")))
  v.conversation_name = String(convName || "").trim() || "New Chat"
  v.is_command = false
  v.response_can_be_text = false
  rc.variables = JSON.stringify(v)
  return rc
}

const agentBody = (req, a, site, model, opts) => {
  const body = JSON.parse(JSON.stringify(AGENT_TEMPLATE))
  const notes = []
  const hex24 = () => randomBytes(12).toString("hex")
  const sid = hex24()
  const conv = String(opts?.conv ?? "").trim() || hex24()
  const text = String(agentText(req)).trim() || "hi"
  const cfg = String(model ?? req?.model ?? "").trim().replace(/^trae-cn\//i, "")

  body.conversation_id = conv
  body.session_id = sid
  body.user_id = String(a?.uid ?? "")
  body.device_id = String(a?.deviceId ?? "")
  body.ide_version = AGENT_IDE_VERSION
  body.model_name = cfg
  body.config_name = cfg
  body.agent_type = "solo_agent"
  body.function = "solo_agent"
  body.request_seq = Number(opts?.seq ?? 1) || 1
  body.history_id_list = []

  // effort arrives already resolved against this model's own
  // reasoning_effort_config.options (light / high / extra_high, or "" when the
  // model does not take the requested one, or is one of the models with thinking
  // switched off). An empty value must leave the field out entirely rather than
  // send a default the model may reject.
  if (opts?.effort) body.reasoning_effort_level = String(opts.effort)
  else delete body.reasoning_effort_level
  body.mode_type = opts?.max ? AGENT_MAX_MODE : 0

  body.extra = { auth_token: String(a?.token ?? "") }
  body.mcp_folder_base_path = join(homedir(), ".trae-cn", "mcps", "s_" + sid)
  body.user_input = {
    id: sid,
    messages: [{ type: "text", text_content: text }],
    query: JSON.stringify([{ type: "text", data: { content: text } }]),
  }
  body.render_context = agentRenderContext(text, a, body, opts?.convName)

  // A model that does not take images gets none: writing them and pointing the
  // body at them would only make it ask Read for a picture it cannot see.
  // opts.sees is seesOf(entry) from the caller — the model list's multimodal.
  const parts = agentAttachmentPartsOf(req)
  const wantsImages = opts?.sees !== false
  // multimodal=false is about pictures only: a .log or .txt still goes through,
  // because the model reads it with Read rather than looking at it
  const keep = wantsImages ? parts : parts.filter((p) => !p.isImage)
  const dropped = parts.length - keep.length
  const saved = agentSaveAttachments(keep, conv, notes)
  if (dropped > 0) {
    notes.push("model takes no images (multimodal=false); dropped " + dropped + " image(s)")
  }
  agentApplyAttachments(body, saved)
  if (notes.length && opts?.log) {
    try {
      for (const n of notes) opts.log("agent attachment: " + n)
    } catch {}
  }
  return body
}
// ------------------------------------------------------------ agent path end

export function v5Request(req, a, site, model, { effort = "", sees = true, imageIds = null, log = null, fn = "", host = "", enterprise = null, conv = "", max = null } = {}) {
  if (AGENT_ACTIVE()) {
    const ab = agentBody(req, a, site, model, {
      conv,
      convName: "",
      effort,
      sees,
      max: max ?? /-max$/i.test(String(req?.model ?? "")),
      seq: 1,
      log: (m) => { if (log) { try { log(m) } catch {} } },
    })
    if (!ab) return null
    const aseal = sealV5(JSON.stringify(ab))
    const ahost = String(site?.hosts?.billing || site?.hosts?.api || "").replace(/\/+$/, "")
    return {
      host: ahost,
      url: ahost + V5_PATH,
      cfg: ab.config_name,
      tools: [],
      sessionKey: "",
      turnCount: 0,
      digest: "",
      headers: v5Headers(a, site, aseal),
      body: aseal.body,
      obj: ab,
      reset: true,
    }
  }

  const tools = declaredTools(req)
  // a Max model: mode_type 2 in the agent asks for the 1M window, and
  // after_compaction makes v5 skip its own compaction (4026 with no history
  // to compact). max comes from the plugin's model list — a -max variant, or
  // a base entry widened to the Max window — because a model whose own name
  // ends in -max (qwen3.8-max, kimi-k3-max) is a config of its own. Measured
  // with the Max window: 473,682 prompt tokens answered, 1,500,000 chars is
  // v5's own single-message cap (4044); 520k estimated tokens stay under it
  const isMax = max ?? /-max$/i.test(String(req?.model ?? ""))
  const asked = fitV5(req?.messages, sees, imageIds, tools, isMax ? 520000 : INPUT_TOKENS)
  const base = wholeOf(asked)
  if (!base.trim()) return null
  const prompt = base + (tools.size ? toolRule(tools) : "")
  const t = JSON.parse(TEMPLATE_TEXT)
  const umid = randomBytes(12).toString("hex")
  t.turn = { user_message_id: umid, conversation_id: randomUUID().replace(/-/g, ""), agent_run_id: "arun_" + randomBytes(10).toString("hex") }
  // model is already the config name: chatBody sends max?.base for a Max
  // request, and a model whose own name ends in -max (qwen3.8-max,
  // kimi-k3-max) is a config of its own, so nothing is trimmed here.
  // Trae CN still lists a few entries the picker hides (is_invisible_to_user):
  // Doubao_1_6 is the older name of Doubao-Seed-Code (the client's built-in
  // preset list still carries both as "Doubao-Seed-Code"), and
  // doubao-for-auto is its auto-routing channel; v5 only answers the visible
  // config, so they are asked as Doubao-Seed-Code. (v5 never answers a turn
  // for these two names itself: progress_notice forever, no reply text.)
  const raw = String(model ?? req?.model ?? "").trim().replace(/^trae-cn\//i, "")
  const cfg = enterprise ? raw : (V5_ALIAS[raw] ?? raw)
  if (!cfg) return null
  // a preset is asked on the host the caller names (a seat that chats on its
  // console asks its presets there, billing the seat pool; the billing host
  // is the fallback), else v5's own
  const h5 = String((enterprise ? enterprise.host : host) || site.hosts.billing).replace(/\/+$/, "")
  const msgs = Array.isArray(req?.messages) ? req.messages : []
  const sysMsgs = msgs.filter((m) => m && /^(system|developer)$/i.test(String(m.role ?? "")))
  const turns = msgs.filter((m) => m && !/^(system|developer)$/i.test(String(m.role ?? "")))
  // a continuation must be on the very transcript the context was built from:
  // the system/developer messages, the turns already sent and the tools are
  // fingerprinted; a transcript that changed in between starts fresh
  const digestOf = (list) => createHash("sha256").update(JSON.stringify([sysMsgs, list, [...tools.values()]])).digest("hex")
  const convKey = conv ? `${String(a?.uid ?? a?.name ?? "")}|${conv}|${cfg}|${String(fn || "").trim()}|${isMax ? "max" : "dev"}|${h5}` : ""
  const prior = convKey ? v5SessionGet(convKey) : null
  let cont = null
  if (prior && prior.contextId && prior.hist?.length && prior.turnCount > 0 && prior.digest === digestOf(turns.slice(0, prior.turnCount))) {
    // the one turn the context holds between the known ones and what is new:
    // the model's own reply, with the text and the calls it made
    const between = turns[prior.turnCount]
    const reply = prior.reply ?? { text: "", calls: [] }
    const calls = (Array.isArray(between?.tool_calls) ? between.tool_calls : []).map((c) => String(c?.id ?? "")).filter(Boolean)
    const sameReply = String(between?.role ?? "").toLowerCase() === "assistant"
      && v5MsgText(between?.content).trim() === String(reply.text ?? "").trim()
      && calls.length === (reply.calls?.length ?? 0) && calls.every((id) => reply.calls.includes(id))
    let cut = turns.length
    while (cut > 0 && String(turns[cut - 1]?.role ?? "").toLowerCase() === "tool") cut--
    const trailing = turns.slice(cut)
    const lastRole = String(turns[turns.length - 1]?.role ?? "").toLowerCase()
    const pending = prior.pending ?? {}
    const tids = trailing.map((m) => String(m.tool_call_id ?? ""))
    if (sameReply && cut === prior.turnCount + 1 && trailing.length > 0
      && tids.every((id) => pending[id]) && Object.keys(pending).every((id) => tids.includes(id))
      && !trailing.some((m) => v5HasImage(m.content))) {
      cont = {
        kind: "tool_results",
        input: { tool_results: { results: trailing.map((m) => {
          const tid = String(m.tool_call_id ?? "")
          const txt = v5MsgText(m.content)
          return { tool_call_id: tid, tool_name: pending[tid] ?? String(m.name ?? ""), status: m.is_error ? "error" : "success", content: txt, output: txt, is_truncated: false }
        }) } },
      }
    } else if (sameReply && lastRole === "user" && turns.length === prior.turnCount + 2 && !v5HasImage(turns[turns.length - 1].content)) {
      cont = {
        kind: "user_followup",
        input: { user_message: { messages: [{ type: "text", text_content: v5MsgText(turns[turns.length - 1].content) || "Continue." }] } },
      }
    }
  }
  const digest = digestOf(turns)
  const agent = t.run_context.agent
  agent.model_name = cfg
  agent.config_name = cfg
  if (isMax) agent.mode_type = 2
  // an enterprise's built-in model (config_source 2) is looked up in the
  // tenant's own list, which only its console host has: the template's
  // fields are a Trae preset's, and it was refused with 500 5900000 as any
  // function. Asked of the console by its bare config_name with these three
  // it answers; api5-normal answers 2001 (no tenant_custom_model table), and
  // so does provider//name on the console (hunterlihao's seat, plugins#3042)
  if (enterprise) {
    agent.config_source = 2
    agent.is_custom_model = true
    agent.provider = String(enterprise.provider ?? "")
  }
  // v5 routes by the agent the request is made as: a model listed only under
  // chat_v3, solo_work_lite or builder_v3 is refused (500 5900000 "V5 request
  // failed") when asked as solo_agent. fn is the function that lists the
  // model; it names the agent, as it did on v3 (solo_agent when none is given)
  const fnName = String(fn || "").trim()
  if (fnName) {
    agent.agent_type = fnName
    agent.agent_id = fnName
    agent.function = fnName
    agent.agent_name = fnName === "solo_agent" ? "Agent" : fnName
  }
  t.options.reasoning_effort_level = levelOf(effort)
  const um = t.input.user_message
  um.messages = [{ type: "text", text_content: prompt }, ...asked.ids.map((image_id) => ({ type: "image", image_id }))]
  um.skill_list_changed = false
  um.materials.chat_memory_context = { user_profile: null, project_memory: null, recent_topics: [] }
  um.materials.session_initial_items = null
  t.history_id_list = []
  if (isMax) t.after_compaction = true
  const rc = t.run_context.base_render_context.render_context
  const v = JSON.parse(rc.variables)
  const clock = beijingClock()
  Object.assign(v, {
    input: prompt, raw_input: prompt, conversation_name: "New chat",
    date: clock.date, current_time: clock.stamp,
    unique_user_id: String(a.deviceId || a.uid || ""),
    external_memory_context: JSON.stringify({ schemaVersion: 1, requestId: umid, settingsRevision: 0, enabled: false, status: "disabled", text: "" }),
    workspace_folder: "", workspace_folders: "", workspace_path: "", workspace_id: "",
    project_name: "", project_id_for_chat_memory: "", project_chat_memory_folder: "",
    chat_memory_folder: "", user_data_dir: "", upload_dir: "", home_dir: "/root",
    global_rule: "", workspace_rule: "", environment_context: "", runtime_environment_context: "",
  })
  rc.variables = JSON.stringify(v)
  const cap = t.run_context.capabilities
  if (tools.size) {
    // client tools ride as an MCP server's deferred tools: the model loads
    // their schema through Trae's ToolSearch, then asks for them through
    // DeferExecuteTool, whose arguments v5Events reads back as the call
    cap.available_tool_list = ["ToolSearch", "DeferExecuteTool"]
    cap.mcp_tool_names = { client: [...tools.keys()] }
    cap.mcp_tools = [{
      server_name: "client", server_label: null, description: null, defer_loading_server_name: "client",
      tools: [...tools.values()].map((fn) => ({
        name: fn.name, label: null, full_label: fn.name, description: fn.description,
        input_schema: typeof fn.parameters === "string" ? fn.parameters : JSON.stringify(fn.parameters),
      })),
    }]
  } else {
    cap.available_tool_list = []
    cap.mcp_tool_names = {}
    cap.mcp_tools = []
  }
  const url = h5 + V5_PATH
  const sealed = sealV5(JSON.stringify(t))
  const reqBase = { host: h5, url, cfg, tools: [...tools.keys()], sessionKey: convKey, turnCount: turns.length, digest }
  if (cont) {
    // the delta request: the template carries the conversation's server-side
    // context_id and history ids, input holds only what is new
    const ct = JSON.parse(TEMPLATE_TEXT)
    ct.turn = { user_message_id: prior.userMessageId, conversation_id: prior.conversationId, agent_run_id: prior.agentRunId, session_id: prior.conversationId }
    ct.context_id = prior.contextId
    ct.history_id_list = [...prior.hist]
    ct.input = cont.input
    delete ct.run_context
    ct.options.reasoning_effort_level = levelOf(effort)
    if (isMax) ct.after_compaction = true
    const csealed = sealV5(JSON.stringify(ct))
    return {
      ...reqBase,
      headers: v5Headers(a, site, csealed),
      body: csealed.body,
      obj: ct,
      cont: cont.kind,
      fresh: { headers: v5Headers(a, site, sealed), body: sealed.body, obj: t },
    }
  }
  return {
    ...reqBase,
    headers: v5Headers(a, site, sealed),
    body: sealed.body,
    obj: t,
    reset: true,
  }
}

// idleMs: reject when the gateway sends nothing at all for that long (a
// legacy model that stays on its progress_notice forever is ended as an
// error instead of holding the turn open; 0 turns the guard off)
async function* readSSE(stream, { idleMs = 0 } = {}) {
  const reader = stream.getReader()
  const dec = new TextDecoder()
  let buf = ""
  let event = ""
  let data = []
  const flush = () => {
    if (!data.length) { event = ""; return null }
    const raw = data.join("\n")
    data = []
    let v = raw
    try { v = JSON.parse(raw) } catch {}
    const out = { event: event || (v && typeof v === "object" ? String(v.event ?? v.type ?? "") : ""), data: v }
    event = ""
    return out
  }
  try {
    for (;;) {
      let timer = null
      const { value, done } = await (idleMs > 0
        ? Promise.race([
            reader.read(),
            new Promise((_, reject) => { timer = setTimeout(() => { const e = new Error("idle"); e.stall = true; reject(e) }, idleMs) }),
          ]).finally(() => { if (timer) clearTimeout(timer) })
        : reader.read())
      if (done) break
      buf += dec.decode(value, { stream: true })
      let i
      while ((i = buf.indexOf("\n")) >= 0) {
        let line = buf.slice(0, i)
        buf = buf.slice(i + 1)
        if (line.endsWith("\r")) line = line.slice(0, -1)
        if (!line) { const e = flush(); if (e) yield e; continue }
        if (line.startsWith(":")) continue
        if (line.startsWith("event:")) { event = line.slice(6).trim(); continue }
        if (line.startsWith("data:")) { data.push(line.slice(5).replace(/^ /, "")); continue }
      }
    }
    if (buf.trim()) {
      const line = buf.replace(/\r$/, "")
      if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""))
      else if (line.startsWith("event:")) event = line.slice(6).trim()
    }
    const e = flush()
    if (e) yield e
  } finally {
    try { await reader.cancel?.() } catch {}
    try { reader.releaseLock?.() } catch {}
  }
}

// resolveDeclared reads a name the model used (in ToolSearch's tool_names or
// DeferExecuteTool's toolName) to the client's declared tool: as written, by
// case, then, when loose, as a label Trae's own agent knows (Read ->
// read_file) when one declared tool's name holds it or is held by it. null
// when none does. Loose is for showing the model a tool's schema, never for
// a call: Bash would run a client's kill_bash.
const normName = (s) => String(s ?? "").toLowerCase().replace(/[^a-z0-9]/g, "")
function resolveDeclared(tools, raw, { loose = false } = {}) {
  const key = String(raw ?? "").trim()
  if (!key) return null
  const all = [...tools.values()]
  if (tools.has(key)) return tools.get(key)
  const k = key.toLowerCase(), n = normName(key)
  const hit = all.find((x) => x.name.toLowerCase() === k)
    ?? (n ? all.find((x) => normName(x.name) === n) : null)
  if (hit) return hit
  if (loose && n.length >= 2) {
    const near = all.filter((x) => { const xn = normName(x.name); return xn.includes(n) || n.includes(xn) })
    if (near.length === 1) return near[0]
  }
  return null
}

function toolSearchText(names, tools) {
  const all = [...tools.values()]
  const items = []
  const seen = new Set()
  for (const n of Array.isArray(names) ? names : [names]) {
    const fn = resolveDeclared(tools, n, { loose: true })
    if (!fn || seen.has(fn.name)) continue
    seen.add(fn.name)
    let schema = fn.parameters
    if (typeof schema !== "string") { try { schema = JSON.stringify(schema, null, 2) } catch { schema = "{}" } }
    items.push(`## ${fn.name}\n${fn.description || ""}\n\nParameters:\n\`\`\`json\n${schema}\n\`\`\``)
  }
  // a name Trae's agent invented (Read, Bash…) still gets the client's real
  // tools laid out, as a bounded list, so the model can pick one it has
  if (!items.length) {
    for (const fn of all.slice(0, 40)) {
      let schema = fn.parameters
      if (typeof schema !== "string") { try { schema = JSON.stringify(schema, null, 2) } catch { schema = "{}" } }
      items.push(`## ${fn.name}\n${fn.description || ""}\n\nParameters:\n\`\`\`json\n${schema}\n\`\`\``)
    }
  }
  if (!items.length) return "No tools are available to this client."
  return `Found ${items.length} tool(s). Use DeferExecuteTool to invoke them.\n\n` + items.join("\n\n")
}

function sumUsage(acc, u) {
  if (!u || typeof u !== "object") return acc
  const p = Number(u.prompt_tokens) || 0
  const c = Number(u.completion_tokens) || 0
  if (!p && !c) return acc
  const r = Number(u.reasoning_tokens) || 0
  const cr = Number(u.cache_read_input_tokens) || 0
  const cw = Number(u.cache_creation_input_tokens) || 0
  if (!acc) return { prompt_tokens: p, completion_tokens: c, total_tokens: p + c, cache_read_input_tokens: cr, cache_creation_input_tokens: cw, reasoning_tokens: r }
  // the prompt of the first call is the turn's prompt, later calls carry it
  // again plus what the turn wrote since; what was written is all of theirs,
  // while what the cache read (and wrote) is the first call's (turnUsage): a
  // later call's cache read can pass the first prompt's size, and read beside
  // prompt_tokens under cache_read_input_tokens that makes magpie count the
  // prompt twice
  acc.completion_tokens += c
  acc.total_tokens = acc.prompt_tokens + acc.completion_tokens
  acc.reasoning_tokens += r
  return acc
}

function cleanUsage(u) {
  if (!u) return null
  const out = {
    prompt_tokens: u.prompt_tokens, completion_tokens: u.completion_tokens, total_tokens: u.total_tokens,
  }
  if (u.cache_read_input_tokens) out.cache_read_input_tokens = u.cache_read_input_tokens
  if (u.cache_creation_input_tokens) out.cache_creation_input_tokens = u.cache_creation_input_tokens
  if (u.reasoning_tokens) out.reasoning_tokens = u.reasoning_tokens
  return out
}

// v5's tool_call_delta pieces can split a string inside nested arguments
// (DeferExecuteTool's {"params":{"command":"..."}} arrives one fragment per
// delta), where agentv3's mergeArgs only joins top-level strings: a nested
// value would be replaced by its last piece. mergeV5Value joins strings at
// any depth the same way (a piece that starts with what is already there is
// the cumulative form), and merges plain objects key by key. v5 also sends
// arrays as sparse diffs (elements already sent come back as {} placeholders
// before the one still being written), so arrays merge by index, one inside
// another too, and an empty placeholder keeps what is already at that index.
function mergeV5Value(cur, v) {
  if (typeof v === "string") return typeof cur === "string" && cur && !v.startsWith(cur) ? cur + v : v
  if (Array.isArray(v)) {
    const next = Array.isArray(cur) ? cur.slice() : []
    v.forEach((item, i) => (next[i] = mergeV5Value(next[i], item)))
    return next
  }
  if (v && typeof v === "object") {
    if (!Object.keys(v).length && cur !== undefined) return cur
    const next = cur && typeof cur === "object" && !Array.isArray(cur) ? { ...cur } : {}
    for (const [k, item] of Object.entries(v)) next[k] = mergeV5Value(next[k], item)
    return next
  }
  return v === null && cur !== undefined ? cur : v
}

function mergeV5Args(pieces) {
  // pieces of one JSON text, cut anywhere, as most APIs stream arguments
  try {
    const whole = JSON.parse(pieces.join(""))
    if (whole && typeof whole === "object" && !Array.isArray(whole)) return whole
  } catch {}
  let out = {}
  for (const p of pieces) {
    let o = p
    if (typeof o === "string") {
      try {
        o = JSON.parse(o)
      } catch {
        continue
      }
    }
    if (!o || typeof o !== "object" || Array.isArray(o)) continue
    out = mergeV5Value(out, o)
  }
  return out
}

// v5Status is the status a v5 refusal goes out with: a prompt too long for v5
// (4026) and a model that never starts are the request's own, and another
// account would answer them the same
export const v5Status = (code, status) => ["4026", "V5_STALL", "V5_COMPACTION_REQUIRED"].includes(String(code)) ? 400 : status

// v5Events reads one v5/generate answer (body, first response) as the v3
// events parts() reads: output {response|reasoning_content|tool_calls},
// token_usage, done, error. ToolSearch/DeferExecuteTool rounds of the v5
// agent loop are followed here to the client's own tool call or the answer.
﻿﻿﻿// ------------------------------------------------------------ agent events
// create_agent_task streams standard multi-line SSE (id:N / event:NAME / data:{})
// and has no output_text_delta. The answer arrives inside the `history` event:
// history_data.messages (a JSON string) -> raw_messages[] -> the entry whose
// role is "assistant" -> content[type="text"].text.
//
// When the model wants a tool it emits `tool_call` events with
// require_local_execution, and the client is expected to run them and POST
// /api/agent/v3/commit_toolcall_result, whose response is another SSE stream
// that usually carries the final answer. This generator drives that loop.
//
// Scope: only Read (text) and ReadMediaFile (images) are executed. Every other
// tool is answered with an explicit failure, because otherwise the model keeps
// probing (Read fails -> Shell -> pip install ...) and burns the whole turn.
const agentJsonEnd = (s, i) => {
  let depth = 0
  let inStr = false
  let esc = false
  for (; i < s.length; i++) {
    const c = s[i]
    if (inStr) {
      if (esc) esc = false
      else if (c === "\\") esc = true
      else if (c === '"') inStr = false
      continue
    }
    if (c === '"') inStr = true
    else if (c === "{" || c === "[") depth++
    else if (c === "}" || c === "]") {
      depth--
      if (depth === 0) return i + 1
    }
  }
  return -1
}

const agentCut = (buf) => {
  const out = []
  const re = /event:(\w+)\s+data:/g
  let m
  while ((m = re.exec(buf))) {
    const start = m.index + m[0].length
    const end = agentJsonEnd(buf, start)
    if (end < 0) continue
    let data = null
    try {
      data = JSON.parse(buf.slice(start, end))
    } catch {
      data = null
    }
    out.push({ event: m[1], data })
  }
  return out
}

const agentAnswerOf = (historyData) => {
  const msgs = historyData?.messages
  if (typeof msgs !== "string" || !msgs) return []
  let parsed = null
  try {
    parsed = JSON.parse(msgs)
  } catch {
    return []
  }
  const list = Array.isArray(parsed?.raw_messages) ? parsed.raw_messages : []
  const texts = []
  for (const r of list) {
    if (String(r?.role ?? "").toLowerCase() !== "assistant") continue
    let text = ""
    if (Array.isArray(r?.content)) {
      for (const c of r.content) {
        if (c && String(c.type ?? "").toLowerCase() === "text") text += String(c.text ?? "")
      }
    } else if (typeof r?.content === "string") {
      text = r.content
    }
    if (text.trim()) texts.push(text)
  }
  return texts
}

const agentReadStream = async (stream, signal) => {
  const out = { buf: "" }
  if (!stream) return out
  const reader = stream.getReader()
  const dec = new TextDecoder()
  for (;;) {
    if (signal?.aborted) {
      try { reader.cancel() } catch {}
      break
    }
    const { done, value } = await reader.read()
    if (done) break
    out.buf += dec.decode(value, { stream: true })
    if (out.buf.length > 8_000_000) break
  }
  return out
}

// Where uploaded files may be read from: only inside the attachments root,
// so a tool call can never reach arbitrary paths on this host.
const AGENT_READ_ROOTS = () =>
  [AGENT_ATTACH_ROOT(), join(homedir(), ".trae-cn")].filter(Boolean)

const agentPathAllowed = (p) => {
  let real = String(p || "")
  try {
    real = agentRealPath(real)
  } catch {}
  const norm = String(real).replace(/\\/g, "/").toLowerCase()
  return AGENT_READ_ROOTS().some((root) => {
    const r = String(root).replace(/\\/g, "/").toLowerCase().replace(/\/+$/, "")
    return norm === r || norm.startsWith(r + "/")
  })
}

// A tool's file_path is whatever the body declared: the real path on Windows,
// the synthetic Windows shape elsewhere. agentRealPath() handles both.

const AGENT_IMAGE_EXT = /\.(png|jpe?g|gif|webp|bmp|tiff?|heic|heif|avif)$/i

// Every file this client can hand over, as Windows-shaped paths (what the body
// declares). Models ask Glob/Shell first when they cannot see the attachment,
// so answering those with a real listing is what gets them to Read it.
const agentFileIndex = () => {
  const out = []
  const root = AGENT_ATTACH_ROOT()
  try {
    for (const d of readdirSync(root)) {
      const dir = join(root, d)
      try {
        if (!statSync(dir).isDirectory()) continue
      } catch {
        continue
      }
      let names = []
      try {
        names = readdirSync(dir)
      } catch {
        continue
      }
      for (const f of names) {
        out.push({
          real: join(dir, f),
          wire: "c:" + BACKSLASH + "Users" + BACKSLASH + "user" + BACKSLASH + ".trae-cn"
            + BACKSLASH + "attachments" + BACKSLASH + d + BACKSLASH + f,
          conv: d,
          name: f,
        })
      }
    }
  } catch {}
  return out
}

const agentGlobReply = (pattern, want) => {
  const all = agentFileIndex()
  const re = new RegExp(
    "^" + String(pattern || "*").replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*\*/g, "\u0000").replace(/\*/g, "[^/\\\\]*")
      .replace(/\?/g, ".").replace(/\u0000/g, ".*") + "$",
    "i",
  )
  const keep = all.filter((x) => {
    if (want) {
      const w = String(want).replace(/\\/g, "/").toLowerCase()
      if (!x.wire.replace(/\\/g, "/").toLowerCase().startsWith(w)) return false
    }
    try {
      return re.test(x.name) || re.test(x.wire)
    } catch {
      return true
    }
  })
  const list = keep.length ? keep : all
  return list.map((x) => x.wire).join("\n")
}

const agentIsImage = (file) => {
  if (AGENT_IMAGE_EXT.test(String(file))) return true
  try {
    const fd = readFileSync(file)
    if (fd.length >= 8 && fd[0] === 0x89 && fd[1] === 0x50 && fd[2] === 0x4e && fd[3] === 0x47) return true
    if (fd.length >= 3 && fd[0] === 0xff && fd[1] === 0xd8) return true
    if (fd.length >= 4 && fd.toString("ascii", 0, 3) === "GIF") return true
    if (fd.length >= 12 && fd.toString("ascii", 0, 4) === "RIFF") return true
  } catch {}
  return false
}

const agentReadText = (file) => {  // the client returns "{lineNo}\t{line}\n" with 1-based numbers
  const raw = readFileSync(file, "utf8")
  const lines = raw.split("\n")
  if (lines.length && lines[lines.length - 1] === "") lines.pop()
  let out = ""
  let truncated = false
  const MAX_CHARS = 400_000
  for (let i = 0; i < lines.length; i++) {
    const piece = (i + 1) + "\t" + lines[i] + "\n"
    if (out.length + piece.length > MAX_CHARS) {
      truncated = true
      break
    }
    out += piece
  }
  return { text: out, truncated }
}

const agentToolRun = async (tool, argsRaw, a, site, log) => {
  const say = (m) => { if (log) { try { log(m) } catch {} } }
  let args = {}
  if (argsRaw && typeof argsRaw === "object") {
    args = argsRaw
  } else {
    try {
      args = typeof argsRaw === "string" ? JSON.parse(argsRaw || "{}") : {}
    } catch {
      args = {}
    }
  }
  const name = String(tool || "")
  const started = Date.now()

  if (name === "Read") {
    const want = String(args.file_path ?? args.path ?? args.file ?? "")
    if (!want) return { status: "failed", resp: "", images: [], started, note: "no file_path" }
    const file = agentRealPath(want)
    if (!agentPathAllowed(file)) {
      say("Read denied outside attachments: " + want)
      return { status: "failed", resp: "", images: [], started, note: "path not allowed" }
    }
    // The client's Read handles images too: for one it answers "An image file
    // has been read." and carries the picture in images[] after an upload.
    if (agentIsImage(file)) {
      try {
        const buf = readFileSync(file)
        const up = await agentUploadImage(buf, a, site, log)
        return {
          status: "success",
          resp: "An image file has been read.",
          images: [{ url: up.storeUri, detail: "auto", size: { width: up.w, height: up.h } }],
          started,
        }
      } catch (e) {
        say("Read(image) failed: " + String(e?.message ?? e))
        return { status: "failed", resp: "", images: [], started, note: String(e?.message ?? e) }
      }
    }
    try {
      const r = agentReadText(file)
      return { status: "success", resp: r.text, images: [], truncated: !!r.truncated, started }
    } catch (e) {
      say("Read failed: " + String(e?.message ?? e))
      return { status: "failed", resp: "", images: [], started, note: String(e?.message ?? e) }
    }
  }

  if (name === "ReadMediaFile") {
    // same behaviour as Read on an image; kept because some models call it
    const want = String(args.file_path ?? args.path ?? args.file ?? "")
    if (!want) return { status: "failed", resp: "", images: [], started, note: "no file_path" }
    const file = agentRealPath(want)
    if (!agentPathAllowed(file)) {
      say("ReadMediaFile denied outside attachments: " + want)
      return { status: "failed", resp: "", images: [], started, note: "path not allowed" }
    }
    try {
      const buf = readFileSync(file)
      const up = await agentUploadImage(buf, a, site, log)
      return {
        status: "success",
        resp: "An image file has been read.",
        images: [{ url: up.storeUri, detail: "auto", size: { width: up.w, height: up.h } }],
        started,
      }
    } catch (e) {
      say("ReadMediaFile failed: " + String(e?.message ?? e))
      return { status: "failed", resp: "", images: [], started, note: String(e?.message ?? e) }
    }
  }

  // Answering Glob with a real listing is what gets the model to Read the file
  // it was already given; refusing it just makes it try Shell instead.
  if (name === "Glob") {
    const pattern = String(args.pattern ?? args.glob ?? args.query ?? "*")
    const want = String(args.path ?? args.cwd ?? args.directory ?? "")
    const list = agentGlobReply(pattern, want)
    if (!list) return { status: "success", resp: "", images: [], started, note: "no files" }
    return { status: "success", resp: list, images: [], started }
  }

  // Everything else is out of scope on purpose. Say so in toolcall_resp, not just
  // the log: the model only reads the response, and a blank failure makes it
  // retry with another tool and burn the turn.
  say("tool not supported: " + name)
  const known = agentFileIndex().slice(0, 12).map((x) => x.wire)
  return {
    status: "failed",
    resp: "Tool " + name + " is not available to this client. Tools that work:"
      + " Read (text and images), ReadMediaFile, Glob."
      + (known.length ? "\nFiles you can Read right now:\n" + known.join("\n") : ""),
    images: [],
    started,
  }
}

const agentCommit = async (ctx, results) => {
  const { a, site, log } = ctx
  const say = (m) => { if (log) { try { log(m) } catch {} } }
  const payload = {
    conversation_id: ctx.conversationId,
    task_id: ctx.taskId,
    toolcall_results: results.map((r) => {
      const dur = Math.max(0, Date.now() - (r.started || Date.now()))
      return {
        toolcall_id: r.toolcallId,
        toolcall_name: r.toolcallName,
        toolcall_resp: r.resp,
        toolcall_status: r.status,
        is_truncated: r.status === "success" ? !!r.truncated : null,
        agent_run_id: ctx.agentRunId,
        images: r.images || [],
        data: {
          toolcall_start_time_ms: r.started || Date.now(),
          toolcall_duration_ms: dur,
          pre_hook_start_time_ms: r.started || Date.now(),
          post_hook_end_time_ms: Date.now(),
          duration_with_hooks_ms: dur,
        },
        plan_item_id: r.planItemId,
      }
    }),
    user_id: String(a?.uid ?? ""),
    device_id: String(a?.deviceId ?? ""),
    access_type: 0,
    permission_profile_id: "auto_approval",
    request_seq: Number(ctx.requestSeq ?? 1) || 1,
    biz_context: { window_type: "Agent" },
  }
  const sealed = sealV5(JSON.stringify(payload))
  const host = String(site?.hosts?.billing || site?.hosts?.api || "").replace(/\/+$/, "")
  say("commit_toolcall_result x" + results.length)
  return fetch(host + "/api/agent/v3/commit_toolcall_result", {
    method: "POST",
    headers: v5Headers(a, site, sealed),
    body: sealed.body,
    signal: AbortSignal.timeout(300_000),
  })
}

async function* agentEvents(body, { signal = null, log = null, dev = null, site = null, conversationId = "" } = {}) {
  const say = (m) => { if (log) { try { log(m) } catch {} } }
  const ctx = { a: dev, site, log, conversationId: String(conversationId || ""), taskId: "", agentRunId: "", requestSeq: 1 }
  let res = { body }
  let rounds = 0
  const MAX_ROUNDS = 6
  let said = false
  let usage = null

  while (rounds++ < MAX_ROUNDS) {
    let buf = ""
    try {
      const got = await agentReadStream(res.body, signal)
      buf = got.buf
    } catch (e) {
      yield { event: "error", data: { code: null, message: String(e?.message ?? e) } }
      return
    }

    const records = agentCut(buf)
    const names = {}
    for (const r of records) names[r.event] = (names[r.event] || 0) + 1
    say("round " + rounds + " records " + records.length + ": " + JSON.stringify(names))

    const calls = []
    for (const rec of records) {
      const d = rec.data
      if (rec.event === "task_created") {
        ctx.taskId = String(d?.task_id ?? ctx.taskId)
        ctx.agentRunId = String(d?.agent_run_id ?? ctx.agentRunId)
      } else if (rec.event === "agent_identity") {
        ctx.agentRunId = String(d?.agent_run_id ?? ctx.agentRunId)
      } else if (rec.event === "tool_call") {
        const tid = String(d?.toolcall_id ?? "")
        const tname = String(d?.tool_name ?? "")
        const args = d?.arguments
        if (!tid || !tname) continue
        // arguments stream as a series of complete JSON objects whose VALUES are
        // progressively extended, not as raw text fragments:
        //   {"path":"","pattern":"**/*"}
        //   {"path":"c:\\Users\\user\\.trae-c"}
        //   {"path":"n\\attachments\\9ca94e11"}
        // so each key's string value accumulates. Concatenating whole JSONs, or
        // overwriting with the last fragment, both produce broken values.
        let c = calls.find((x) => x.toolcallId === tid)
        if (!c) {
          c = {
            toolcallId: tid, toolName: tname, argAcc: {},
            planItemId: String(d?.plan_item_id ?? ""),
            requireLocal: d?.require_local_execution !== false,
          }
          calls.push(c)
        }
        if (d?.plan_item_id && !c.planItemId) c.planItemId = String(d.plan_item_id)
        let frag = null
        if (typeof args === "string") {
          if (!args || args === "{}") continue
          try {
            frag = JSON.parse(args)
          } catch {
            frag = null
          }
        } else if (args && typeof args === "object") {
          frag = args
        }
        if (!frag || typeof frag !== "object") continue
        for (const k of Object.keys(frag)) {
          const v = frag[k]
          if (typeof v === "string") {
            c.argAcc[k] = String(c.argAcc[k] ?? "") + v
          } else {
            c.argAcc[k] = v
          }
        }
      } else if (rec.event === "history") {
        for (const text of agentAnswerOf(d?.history_data)) {
          said = true
          yield { event: "output", data: { response: text } }
        }
      } else if (rec.event === "token_usage") {
        usage = d || null
      } else if (rec.event === "error") {
        yield { event: "error", data: d || { code: null, message: "Trae CN agent stream error" } }
      }
    }

    if (!calls.length) {
      say("round " + rounds + ": no tool calls, done")
      break
    }

    const results = []
    for (const c of calls) {
      if (!c.requireLocal) {
        results.push({
          toolcallId: c.toolcallId, toolcallName: c.toolName,
          status: "failed", resp: "", images: [], started: Date.now(),
          planItemId: c.planItemId,
        })
        continue
      }
      const r = await agentToolRun(c.toolName, c.argAcc, dev, site, log)
      results.push({
        toolcallId: c.toolcallId, toolcallName: c.toolName,
        status: r.status, resp: r.resp, images: r.images,
        truncated: r.truncated, started: r.started,
        planItemId: c.planItemId,
      })
      say("tool " + c.toolName + " -> " + r.status + (r.note ? " (" + r.note + ")" : ""))
    }

    try {
      res = await agentCommit(ctx, results)
    } catch (e) {
      yield { event: "error", data: { code: null, message: "commit_toolcall_result: " + String(e?.message ?? e) } }
      break
    }
    if (!res.ok) {
      let detail = ""
      try { detail = (await res.text()).slice(0, 200) } catch {}
      yield { event: "error", data: { code: null, message: "commit_toolcall_result HTTP " + res.status + " " + detail } }
      break
    }
  }

  if (usage) yield { event: "token_usage", data: usage }
  if (!said) say("agent stream produced no assistant text")
  yield { event: "done", data: { finish_reason: "stop" } }
}
// -------------------------------------------------------- agent events end

export async function* v5Events(body, { dev, site, v5, req, tools: reqTools = [], signal = null, log = null } = {}) {
  if (AGENT_ACTIVE()) {
    yield* agentEvents(body, {
      signal, log, dev, site,
      conversationId: String(v5?.obj?.conversation_id ?? ""),
    })
    return
  }

  const tools = declaredTools({ tools: reqTools, tool_choice: req?.tool_choice })
  let turn = v5.obj.turn
  let turnContext = v5.obj.turn_context
  let options = v5.obj.options
  let renderState = v5.obj.render_state
  let bizContext = v5.obj.biz_context
  let compaction = v5.obj.compaction_capabilities
  const isMax = v5.obj?.after_compaction === true
  const sessionKey = v5.sessionKey || ""
  const hasTools = tools.size > 0
  const say = (m) => { if (log) { try { log(m) } catch {} } }
  // a continuation's body already carries the conversation's context_id and
  // history ids: the rounds after the first (continueTurn, tool rounds) must
  // keep them, not start from what this turn's stream alone gave
  const ctxState = {
    ctx: String(v5.obj?.context_id ?? ""),
    hist: Array.isArray(v5.obj?.history_id_list) ? [...v5.obj.history_id_list] : [],
  }
  let resp = { body, status: 200 }
  let anyOut = false
  let outText = ""
  // a turn the client cancels mid-stream: the aborted fetch alone may leave
  // v5 generating (and billing) on the server; tell it to stop
  let completed = false
  let stopSent = false
  const stopRun = () => {
    if (completed || stopSent || !ctxState.ctx) return
    stopSent = true
    try {
      const stopUrl = v5.url.slice(0, -V5_PATH.length) + V5_STOP_PATH
      const sealed = sealV5(JSON.stringify({ context_id: ctxState.ctx, action: "cancel" }))
      fetch(stopUrl, { method: "POST", headers: v5Headers(dev, site, sealed), body: sealed.body }).catch(() => {})
    } catch {}
  }
  if (signal) signal.addEventListener("abort", stopRun, { once: true })
  const remember = (calls) => {
    if (!sessionKey || !ctxState.ctx || !ctxState.hist.length) return
    const st = (!v5.reset && v5SessionGet(sessionKey)) || { hist: [], pending: {}, turnCount: 0 }
    st.contextId = ctxState.ctx
    // the list already holds the earlier turns' ids (a continuation starts
    // from them) and any replaces_history_ids applied this turn
    st.hist = [...ctxState.hist]
    st.conversationId = turn?.conversation_id ?? st.conversationId
    st.userMessageId = turn?.user_message_id ?? st.userMessageId
    st.agentRunId = turn?.agent_run_id ?? st.agentRunId
    if (Number.isFinite(v5.turnCount)) st.turnCount = v5.turnCount
    if (v5.digest) st.digest = v5.digest
    st.pending = {}
    for (const c of calls ?? []) if (c?.id) st.pending[c.id] = c.name ?? ""
    st.reply = { text: outText, calls: (calls ?? []).map((c) => String(c?.id ?? "")).filter(Boolean) }
    v5SessionPut(sessionKey, st)
  }
  let agg = null
  const MAX_ROUNDS = 10
  // THOUGHT_ROUNDS bounds the asks in a row that reasoned and wrote
  // nothing, as the v3 path's THOUGHT_ROUNDS does: a model that stopped
  // after reasoning only is asked to go on with the answer. Its reasoning
  // is not sent back, so a model that never gets past it would spend
  // every round on it.
  const THOUGHT_ROUNDS = 3
  const THINK_ON = "Your previous reply ended after reasoning only, before you wrote any answer or made any tool call. Do not start your reasoning over: keep it short and write the answer or make the tool call directly now."
  // REJECT_ROUNDS bounds the follow-ups after a tool call v5 refused because
  // the model used a bare tool name instead of ToolSearch -> DeferExecuteTool
  const REJECT_ROUNDS = 2
  let saidText = false // any non-blank answer text written so far
  let reasoned = false // any reasoning so far
  let thinkRounds = 0 // rounds in a row that reasoned and wrote nothing
  let toolRounds = 0 // follow-ups after a refused / missing tool call
  // continueTurn asks the same conversation to go on after a round that
  // reasoned and wrote nothing: a follow-up user_message on the stream's
  // context_id + history_id_list, the shape the client sends for a
  // follow-up turn. The history stays on Trae's side, so the follow-up
  // does not resend it.
  const continueTurn = async (text = THINK_ON) => {
    if (!ctxState.ctx) return null
    const payload = {
      context_id: ctxState.ctx,
      history_id_list: [...ctxState.hist],
      input: { user_message: { messages: [{ type: "text", text_content: text }] } },
      turn_context: turnContext, options, render_state: renderState, turn, biz_context: bizContext,
      compaction_capabilities: compaction, output_length_recovery_supported: true, trustlayer_context: {},
      ...(isMax ? { after_compaction: true } : {}),
    }
    const sealed = sealV5(JSON.stringify(payload))
    try {
      const res = await fetch(v5.url, { method: "POST", headers: v5Headers(dev, site, sealed), body: sealed.body, signal })
      if (!res.ok) {
        res.body?.cancel?.().catch(() => {})
        return null
      }
      return res
    } catch {
      return null
    }
  }
  for (let round = 0; round < MAX_ROUNDS; round++) {
    let finish = ""
    let status = "completed"
    let usage = null
    let streamErr = null
    const calls = new Map()
    const roundRejected = []
    let stalled = false
    let lastProgress = Date.now()
    let held = []
    let heldChars = 0
    let heldAt = 0
    let released = false
    try {
    for await (const { event, data } of readSSE(resp.body, { idleMs: STALL_MS })) {
      const d = data && typeof data === "object" ? data : {}
      // a sub-agent's own stream is not the client's answer (v3 visible())
      if (d.parent_agent_run_id) continue
      // only real output counts as progress: a progress_notice (or any other
      // chatter) repeating without an answer is a model stuck, not a live turn
      const now = Date.now()
      if (PROGRESS.has(event)) lastProgress = now
      else if (now - lastProgress > STALL_MS) { stalled = true; break }
      if (event === "error") {
        streamErr = { code: d.code ?? null, message: String(d.message ?? d.msg ?? d.error ?? "Trae CN v5 returned an error") }
        break
      }
      if (event === "context_config") {
        if (!ctxState.ctx && d.context_id) ctxState.ctx = String(d.context_id)
        continue
      }
      if (event === "history") {
        // a history entry that replaces others (a compaction) drops them
        const rep = d.replaces_history_ids ?? d.history?.replaces_history_ids
        if (Array.isArray(rep)) for (const r of rep) {
          const i = ctxState.hist.indexOf(String(r))
          if (i >= 0) ctxState.hist.splice(i, 1)
        }
        const hid = d.history?.history_id
        if (hid && !ctxState.hist.includes(hid)) ctxState.hist.push(String(hid))
        // a bare-name tool call v5 refused: the refusal rides that call's
        // history entry, with the tool's name as its source
        const src = String(d.history?.source ?? "").trim()
        const said = typeof d.history?.messages === "string" ? d.history.messages : JSON.stringify(d.history?.messages ?? "")
        if (src && !roundRejected.includes(src) && /not available in given tool list/i.test(said)) {
          roundRejected.push(src)
        }
        continue
      }
      // text and reasoning stream on as they arrive (a reader waiting on
      // the first token gets it at once, not at the end of the turn)
      if (event === "reasoning_delta") {
        // A discovery round (the model asking ToolSearch for the client's
        // tool schemas) is Trae's own step, not the client's answer: its
        // reasoning is held until the round shows what it is and dropped
        // when the round only searched, as the v3 path's visible() does. A
        // long or slow stream goes out at once so a real answer still streams.
        const piece = typeof d.delta === "string" ? d.delta : ""
        if (piece) {
          reasoned = true
          if (!hasTools || released) { anyOut = true; yield { event: "output", data: { reasoning_content: piece } } }
          else {
            if (!held.length) heldAt = Date.now()
            held.push(piece)
            heldChars += piece.length
            if (heldChars >= 4096 || Date.now() - heldAt >= 2000) {
              released = true
              for (const s of held) { anyOut = true; yield { event: "output", data: { reasoning_content: s } } }
              held = []
            }
          }
        }
        continue
      }
      if (event === "output_text_delta") {
        if (typeof d.delta === "string" && d.delta) {
          if (d.delta.trim()) saidText = true
          outText += d.delta
          for (const s of held) { anyOut = true; yield { event: "output", data: { reasoning_content: s } } }
          held = []
          anyOut = true
          yield { event: "output", data: { response: d.delta } }
        }
        continue
      }
      if (event === "tool_call_delta") {
        const id = String(d.tool_call_id ?? d.id ?? d.index ?? "")
        const c = calls.get(id) ?? { id: String(d.tool_call_id ?? ""), name: "", pieces: [], target: "" }
        calls.set(id, c)
        if (d.tool_name) c.name = String(d.tool_name)
        if (d.execution_target) c.target = String(d.execution_target)
        if (typeof d.arguments_delta === "string" && d.arguments_delta) c.pieces.push(d.arguments_delta)
        continue
      }
      if (event === "token_usage") {
        usage = sumUsage(usage ?? null, d)
        continue
      }
      if (event === "request_completion") {
        status = String(d.status ?? status)
        // some models (DeepSeek-V4-Flash-Official, Doubao-Seed-Code,
        // doubao-seed-2.2-turbo) end with {"status":"completed"} and no
        // finish_reason at all: a completed turn is a stop, not a broken stream
        finish = String(d.finish_reason ?? d.stop_reason ?? "")
        if (!finish && status === "completed") finish = "stop"
        break
      }
    }
    } catch (e) {
      if (e?.stall) stalled = true
      else throw e
    }
    if (stalled) {
      // answered as a 400 (v5Status): a gateway asks a 5xx of another
      // account, which would just wait out another stall
      yield { event: "error", data: { code: "V5_STALL", message: `Trae CN v5 made no progress for ${Math.round(STALL_MS / 1000)}s (model ${v5.cfg ?? ""})` } }
      return
    }
    if (streamErr) {
      if (v5.cont && v5.fresh && !anyOut && round === 0) {
        // the server no longer knows this conversation's context (expired, or
        // dropped between turns): ask again with the whole transcript
        say(`continuation refused (${streamErr.code}); asking with the whole transcript`)
        v5Forget(sessionKey)
        try {
          const res = await fetch(v5.url, { method: "POST", headers: v5.fresh.headers, body: v5.fresh.body, signal })
          if (res.ok && res.body) {
            resp = res
            ctxState.ctx = ""
            ctxState.hist = []
            const fo = v5.fresh.obj ?? {}
            turn = fo.turn ?? turn
            turnContext = fo.turn_context ?? turnContext
            options = fo.options ?? options
            renderState = fo.render_state ?? renderState
            bizContext = fo.biz_context ?? bizContext
            compaction = fo.compaction_capabilities ?? compaction
            continue
          }
          res.body?.cancel?.().catch(() => {})
        } catch (e) {
          say(`fresh retry failed: ${e?.message ?? e}`)
        }
      }
      yield { event: "error", data: { code: streamErr.code, message: streamErr.message } }
      return
    }
    if (!finish) {
      // a request_completion whose status is not "completed" says why v5
      // stopped; keep it in the message instead of blaming a cut stream.
      // compaction_required: the context is full — drop it and answer 400
      // (v5Status) so the client compacts, rather than quietly retrying with
      // a truncated transcript
      const stopped = status && status !== "completed"
      if (stopped) v5Forget(sessionKey)
      yield {
        event: "error",
        data: stopped
          ? { code: `V5_${String(status).toUpperCase()}`, message: `Trae's v5 turn ended as ${status}` }
          : { code: null, message: "Trae's v5 stream ended before its turn did" },
      }
      return
    }
    agg = sumUsage(agg, usage)
    const parsed = [...calls.values()].filter((c) => c.name).map((c) => ({
      id: c.id, name: c.name, target: c.target, args: mergeV5Args(c.pieces),
    }))
    const isReal = (c) => {
      if (c.name === "DeferExecuteTool") return true
      if (c.name === "ToolSearch") return false
      return tools.has(c.name) || [...tools.keys()].some((n) => n.toLowerCase() === c.name.toLowerCase())
    }
    const real = parsed.filter(isReal)
    const searches = parsed.filter((c) => c.name === "ToolSearch")
    if (finish === "tool_calls" && searches.length && !real.length) {
      // Trae's own discovery step: answer ToolSearch with our schemas and
      // ask the next round with the result
      held = []
      const results = searches.map((c) => {
        const a = c.args && typeof c.args === "object" ? c.args : {}
        const names = Array.isArray(a.tool_names) ? a.tool_names : Array.isArray(a.names) ? a.names : a.tool_name ? [a.tool_name] : a.query ? [a.query] : []
        return {
          tool_call_id: c.id || "call_" + randomBytes(8).toString("hex"),
          tool_name: "ToolSearch", status: "success",
          content: toolSearchText(names, tools), is_truncated: false,
        }
      })
      say(`round ${round + 1}: ToolSearch ${searches.map((c) => c.name).join(",")} -> ${results.length} result(s)`)
      if (!ctxState.ctx) {
        yield { event: "error", data: { code: null, message: "Trae's v5 stream gave no context_id for its continuation" } }
        return
      }
      const payload = {
        context_id: ctxState.ctx,
        history_id_list: [...ctxState.hist],
        input: { tool_results: { results, materials: { goal: { reason: 4 }, session_initial_items: null } } },
        turn_context: turnContext, options, render_state: renderState, turn, biz_context: bizContext,
        compaction_capabilities: compaction, output_length_recovery_supported: true, trustlayer_context: {},
        ...(isMax ? { after_compaction: true } : {}),
      }
      const sealed = sealV5(JSON.stringify(payload))
      let res
      try {
        res = await fetch(v5.url, { method: "POST", headers: v5Headers(dev, site, sealed), body: sealed.body, signal })
      } catch (e) {
        yield { event: "error", data: { code: null, message: `Trae CN v5 continuation failed: ${e?.message ?? e}` } }
        return
      }
      if (!res.ok) {
        const text = await res.text().catch(() => "")
        let code = null, message = text.slice(0, 300)
        try { const j = JSON.parse(text); code = j.code ?? null; message = j.message || message } catch {}
        yield { event: "error", data: { code, message: message || `HTTP ${res.status}` } }
        return
      }
      resp = res
      continue
    }
    if (finish === "tool_calls" && parsed.length && !real.length) {
      const names = parsed.map((c) => c.name).join(", ")
      yield { event: "error", data: { code: null, message: `Trae CN v5 called a tool this client did not declare: ${names}` } }
      return
    }
    // a bare-name tool call v5 refused (or a tool_calls finish with no call
    // parsed at all): the client would see a turn that stopped with no tool
    // call. Ask the same context to make the call through ToolSearch ->
    // DeferExecuteTool, as Trae-mouth's native_v5 retries with a reminder.
    // Only when the client has tools, or the model is told to use one that
    // isn't there; and a round that went on after the refusal to write its
    // answer and stop is an answer, not to be written a second time.
    if (!real.length && tools.size && (finish === "tool_calls" || (roundRejected.length && !saidText)) && toolRounds < REJECT_ROUNDS) {
      toolRounds++
      const named = roundRejected.slice(0, 3)
      const text = named.length
        ? `Your previous turn called the tool ${named.join(", ")} directly by its bare name and the call was refused. Every tool call in this session goes through ToolSearch first and then DeferExecuteTool. Make the call now in exactly that form: ToolSearch({"tool_names":["${named[0]}"]}) and then DeferExecuteTool({"toolName":"${named[0]}","params":{<arguments of the tool>}}).`
        : 'Your previous turn ended as a tool call turn without a tool call being made. Every tool call in this session goes through ToolSearch first and then DeferExecuteTool. If the task needs a tool, make the call now in exactly that form: ToolSearch({"tool_names":["<ToolName>"]}) and then DeferExecuteTool({"toolName":"<ToolName>","params":{<arguments of the tool>}}).'
      const next = await continueTurn(text)
      if (next) {
        say(`round ${round + 1}: tool call refused or missing, asking again (${toolRounds}/${REJECT_ROUNDS})`)
        resp = next
        continue
      }
    }
    // a round that reasoned and stopped with no answer text and no tool
    // call is not an answer (plugins#2961): ask the conversation to go on,
    // as the v3 path does with THINK_ON. A reply that still wrote nothing
    // after THOUGHT_ROUNDS, or one with no reasoning in it either, is left
    // empty as before, for the gateway to see and fail over on.
    if (!real.length && !saidText && reasoned && finish !== "tool_calls" && thinkRounds < THOUGHT_ROUNDS) {
      thinkRounds++
      const next = await continueTurn()
      if (next) {
        say(`round ${round + 1}: reasoning only, asking again (${thinkRounds}/${THOUGHT_ROUNDS})`)
        resp = next
        continue
      }
    }
    // text and reasoning were yielded as they arrived
    if (real.length) {
      for (const s of held) { anyOut = true; yield { event: "output", data: { reasoning_content: s } } }
      held = []
      const face = new Map()
      const tcs = real.map((c, i) => {
        let name = c.name
        let args = c.args && typeof c.args === "object" && !Array.isArray(c.args) ? c.args : {}
        if (name === "DeferExecuteTool") {
          const tn = String(args.toolName ?? args.tool_name ?? args.name ?? "").trim()
          let params = args.params ?? args.arguments ?? args.input ?? args.args ?? {}
          if (typeof params === "string") { try { params = JSON.parse(params) } catch { params = { input: params } } }
          if (!params || typeof params !== "object" || Array.isArray(params)) params = {}
          name = resolveDeclared(tools, tn)?.name ?? (tn || name)
          args = params
        } else {
          const declared = [...tools.values()].find((t) => t.name.toLowerCase() === name.toLowerCase())
          if (declared) name = declared.name
        }
        const id = c.id || "call_" + randomBytes(8).toString("hex")
        face.set(id, c.name)
        return { index: i, id, type: "function", function: { name, arguments: JSON.stringify(args) } }
      }).filter((c) => c.function.name && c.function.name !== "DeferExecuteTool")
      if (tcs.length) {
        yield { event: "output", data: { tool_calls: tcs } }
        const cu = cleanUsage(agg)
        if (cu) yield { event: "token_usage", data: cu }
        remember(tcs.map((c) => ({ id: c.id, name: face.get(c.id) ?? c.function.name })))
        completed = true
        yield { event: "done", data: { finish_reason: "tool_calls" } }
      } else {
        const cu = cleanUsage(agg)
        if (cu) yield { event: "token_usage", data: cu }
        remember([])
        completed = true
        yield { event: "done", data: { finish_reason: "stop" } }
      }
      return
    }
    for (const s of held) { anyOut = true; yield { event: "output", data: { reasoning_content: s } } }
    held = []
    const cu = cleanUsage(agg)
    if (cu) yield { event: "token_usage", data: cu }
    remember([])
    completed = true
    yield { event: "done", data: { finish_reason: finish || "stop" } }
    return
  }
  yield { event: "error", data: { code: null, message: "Trae CN v5 took too many tool-discovery rounds" } }
}
