// GET and PATCH /api/server, /api/node and /api/blocking: read the settings
// that run, and change some of them. POST /api/server/check, /api/node/check
// and /api/blocking/check run the checks of the save on the same body, and
// change nothing (the dry run). The server builds /api/blocking/check later,
// and until then it answers 404 (ADR-036.6, ADR-040). Each read gives the tag of its revision in its ETag,
// and each change sends that tag back in If-Match as it came (ADR-029).
// Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type ServerSettings = components["schemas"]["Server"]
export type NodeSettings = components["schemas"]["Node"]
export type BlockingSettings = components["schemas"]["Blocking"]
export type Applied = components["schemas"]["Applied"]
export type CheckedChange = components["schemas"]["CheckedChange"]

// The settings and the tag of the answer. useRead takes an Outcome,
// which has no tag, so the tag travels inside the data.
export type Settings<T> = { settings: T; etag: string | undefined }

// One value in the body of a change. A null puts the setting back to its
// default (C6). The server refuses an object, so this type keeps it out of
// the body.
export type SettingValue = boolean | number | string | readonly (number | string)[] | null

// The body of a change: the setting names, a [zones] setting by its dotted
// name, such as zones.retry.
export type SettingsBody = Record<string, SettingValue>

// The body of a change of blocking.toml: a setting, or a list of tables such
// as the sources, which goes whole as a list of objects (ADR-033, ADR-040).
export type BlockingBody = Record<string, SettingValue | readonly Readonly<Record<string, unknown>>[]>

// Every change of a settings file sends the tag of the read and the key of
// its command, so a resend never applies twice.
export type Guard = { ifMatch: string; idempotencyKey: string; signal?: AbortSignal }

// The guard of a change that takes a key and no If-Match, such as the freeze
// and the thaw of a zone: the server refuses If-Match there with 400.
export type KeyGuard = { idempotencyKey: string; signal?: AbortSignal }

export function readServerSettings(
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Settings<ServerSettings>>> {
  return readSettings<ServerSettings>("/api/server", signal, send)
}

export function changeServerSettings(body: SettingsBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return changeSettings("/api/server", body, guard, send)
}

export function readNodeSettings(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Settings<NodeSettings>>> {
  return readSettings<NodeSettings>("/api/node", signal, send)
}

export function changeNodeSettings(body: SettingsBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return changeSettings("/api/node", body, guard, send)
}

// blocking.toml: the sources, the rules and the single settings of blocking
// (ADR-040). A list of tables goes whole in the body (ADR-033).
export function readBlocking(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Settings<BlockingSettings>>> {
  return readSettings<BlockingSettings>("/api/blocking", signal, send)
}

export function changeBlocking(body: BlockingBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return changeSettings("/api/blocking", body, guard, send)
}

export function checkBlocking(body: BlockingBody, guard: Guard, send?: typeof fetch): Promise<Result<CheckedChange>> {
  return checkSettings("/api/blocking/check", body, guard, send)
}

// The dry run of a change: the body of the PATCH, with the If-Match and the
// key that the save sends. A check records nothing, so the key stays free
// for the save, and the server answers the check as it answers that save.
export function checkServerSettings(
  body: SettingsBody,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<CheckedChange>> {
  return checkSettings("/api/server/check", body, guard, send)
}

export function checkNodeSettings(
  body: SettingsBody,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<CheckedChange>> {
  return checkSettings("/api/node/check", body, guard, send)
}

async function readSettings<T>(
  path: string,
  signal: AbortSignal | undefined,
  send: typeof fetch | undefined,
): Promise<Result<Settings<T>>> {
  const result = await request<T>("GET", path, { signal }, send)
  if (!result.ok) return result
  return { ok: true, data: { settings: result.data, etag: result.etag }, etag: result.etag }
}

// request sends the forgery token.
function changeSettings(
  path: string,
  body: SettingsBody | BlockingBody,
  guard: Guard,
  send: typeof fetch | undefined,
): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  return request<Applied>("PATCH", path, { body, ifMatch, idempotencyKey, signal }, send)
}

function checkSettings(
  path: string,
  body: SettingsBody | BlockingBody,
  guard: Guard,
  send: typeof fetch | undefined,
): Promise<Result<CheckedChange>> {
  const { ifMatch, idempotencyKey, signal } = guard
  return request<CheckedChange>("POST", path, { body, ifMatch, idempotencyKey, signal }, send)
}
