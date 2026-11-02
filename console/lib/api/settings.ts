// GET and PATCH /api/server, /api/node and /api/blocking: read the settings
// that run, and change some of them. POST /api/server/check, /api/node/check
// and /api/blocking/check run the checks of the save on the same body, and
// change nothing (the dry run). The server builds /api/blocking/check later,
// and until then it answers 404 (ADR-036.6, ADR-040). Each read gives the tag of its revision in its ETag,
// and each change sends that tag back in If-Match as it came (ADR-029).
// Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import {
  checkBlocking as postCheckBlocking,
  checkNode,
  checkServer,
  patchBlocking,
  patchNode,
  patchServer,
  readBlocking as getBlocking,
  readNode,
  readServer,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"

export type ServerSettings = Gen.Server
export type NodeSettings = Gen.Node
export type BlockingSettings = Gen.Blocking
export type Applied = Gen.Applied
export type CheckedChange = Gen.CheckedChange

// The settings and the tag of the answer. The data of a query has no tag of
// its own, so the tag travels inside the data, and the two never part.
export type Settings<T> = { settings: T; etag: string | undefined }

// The settings of each file that a form reads. The devices of clients.toml
// have their own query, in devices.ts.
type Files = { server: ServerSettings; node: NodeSettings; blocking: BlockingSettings }
type Read<T> = (signal?: AbortSignal, send?: typeof fetch) => Promise<Result<Settings<T>>>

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
  return withTag(call(readServer({ signal, fetch: send })))
}

// A body holds the setting names of the table of fields, as an open record. The server checks
// each name, so the body goes as the patch type of its file.
export function changeServerSettings(body: SettingsBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(patchServer({ body: body as Gen.ServerPatch, ...guarded(guard), fetch: send }))
}

export function readNodeSettings(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Settings<NodeSettings>>> {
  return withTag(call(readNode({ signal, fetch: send })))
}

export function changeNodeSettings(body: SettingsBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(patchNode({ body: body as Gen.NodePatch, ...guarded(guard), fetch: send }))
}

// blocking.toml: the sources, the rules and the single settings of blocking
// (ADR-040). A list of tables goes whole in the body (ADR-033).
export function readBlocking(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Settings<BlockingSettings>>> {
  return withTag(call(getBlocking({ signal, fetch: send })))
}

export function changeBlocking(body: BlockingBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(patchBlocking({ body: body as Gen.BlockingPatch, ...guarded(guard), fetch: send }))
}

export function checkBlocking(body: BlockingBody, guard: Guard, send?: typeof fetch): Promise<Result<CheckedChange>> {
  return call(postCheckBlocking({ body: body as Gen.BlockingPatch, ...guarded(guard), fetch: send }))
}

// The dry run of a change: the body of the PATCH, with the If-Match and the
// key that the save sends. A check records nothing, so the key stays free
// for the save, and the server answers the check as it answers that save.
export function checkServerSettings(
  body: SettingsBody,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<CheckedChange>> {
  return call(checkServer({ body: body as Gen.ServerPatch, ...guarded(guard), fetch: send }))
}

export function checkNodeSettings(
  body: SettingsBody,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<CheckedChange>> {
  return call(checkNode({ body: body as Gen.NodePatch, ...guarded(guard), fetch: send }))
}

const READS: { [F in keyof Files]: Read<Files[F]> } = {
  server: readServerSettings,
  node: readNodeSettings,
  blocking: readBlocking,
}

// The query of a settings file, under ["settings", file]. Its data is the
// settings with the tag of the read, so the form takes both from one answer.
export function settingsQuery<F extends keyof Files>(file: F, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.settings(file),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<Settings<Files[F]>> => {
      const read: Read<Files[F]> = READS[file]
      return unwrap(await read(signal, send))
    },
  }
}

async function withTag<T>(answer: Promise<Result<T>>): Promise<Result<Settings<T>>> {
  const result = await answer
  if (!result.ok) return result
  return { ok: true, data: { settings: result.data, etag: result.etag }, etag: result.etag }
}

// The headers of a change of a settings file, and its signal. The client sends the forgery token.
function guarded({ ifMatch, idempotencyKey, signal }: Guard) {
  return { headers: { "if-match": ifMatch, "idempotency-key": idempotencyKey }, signal }
}
