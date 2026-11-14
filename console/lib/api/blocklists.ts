// GET /api/blocking/sources, the refresh and accept of one source, the
// refresh of every source, the catalog of the known lists, and the upload,
// the read and the delete of a list file. A server that
// keeps no lists answers 503 to the reads of the sources. Tests
// give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import {
  acceptBlocklistSource,
  blockingSources,
  deleteListFile,
  readCatalog as readCatalogRoute,
  readListFile as readListFileRoute,
  refreshAll,
  refreshBlocklistSource,
  upload,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import type { Applied, Guard } from "./settings.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"
import { keys } from "./keys.ts"

export type SourceReport = Gen.SourceReport
export type SourceRun = Gen.SourceRun
export type KnownList = Gen.CatalogEntry
export type ListUploaded = Gen.ListUploaded

// The answer of a refresh or an accept. `done` holds the report of the
// source after the pass. `running` means that the pass took longer than the
// 20 seconds that the server waits, and goes on.
export type PassAnswer = { kind: "done"; source: SourceReport } | { kind: "running" }

// The answer of a refresh of every source. `done` holds one row for each
// source, in the order of blocking.toml. `running` means that the run took
// longer than the 20 seconds that the server waits, and goes on.
export type RunAnswer = { kind: "done"; sources: SourceRun[] } | { kind: "running" }

export function readBlocklists(signal?: AbortSignal, send?: typeof fetch): Promise<Result<SourceReport[]>> {
  return call(blockingSources({ signal, fetch: send }))
}

// The query of the sources. A 503 of a server that keeps no lists is its error, as any failure.
export function sourcesQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.blockingSources,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readBlocklists(signal, send)),
  }
}

// GET /api/blocking/catalog: the known lists, in the order of the server. The
// table is built into the server, and the route fetches nothing.
export function readCatalog(signal?: AbortSignal, send?: typeof fetch): Promise<Result<KnownList[]>> {
  return call(readCatalogRoute({ signal, fetch: send }))
}

// PUT /api/blocking/sources/{id}/list: the text of a list file, which the
// server writes as blocklists/<id>.txt with its source, in one revision. The
// query `action` names what the list does. The query `accept` names the
// checksum of a 409 list-shrinks, so the server lands the smaller list and
// runs the pass that takes it. Its answer is a 200 with `accepted`, or a 202
// with `pass_running` where the pass still runs, both a ListUploaded. It
// sends the tag of the read of GET /api/blocking in If-Match, and a key. The
// text goes as it is, in UTF-8: the generated route says text/plain alone,
// so this names the charset.
export function uploadList(
  request: { id: string; action: Gen.UploadAction; text: string; accept?: string },
  { ifMatch, idempotencyKey, signal }: Guard,
  send?: typeof fetch,
): Promise<Result<ListUploaded>> {
  const { id, action, text, accept } = request
  const headers = {
    "if-match": ifMatch,
    "idempotency-key": idempotencyKey,
    "content-type": "text/plain; charset=utf-8",
  }
  const query = accept === undefined ? { action } : { action, accept }
  return call(upload({ path: { id }, query, body: text, headers, signal, fetch: send }))
}

// GET /api/blocking/sources/{id}/list: the file of the running revision,
// byte for byte. A file that is not UTF-8 comes as application/octet-stream,
// so the answer is a Blob and never text, and its bytes stay as they are. An
// empty file gives an empty Blob.
export async function readListFile(id: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<Blob>> {
  const headers = { accept: "text/plain, application/octet-stream" }
  const result = await call(readListFileRoute({ path: { id }, headers, parseAs: "blob", signal, fetch: send }))
  if (!result.ok) return result
  const data: unknown = result.data
  return { ok: true, data: data instanceof Blob ? data : new Blob([]), etag: result.etag }
}

// DELETE /api/blocking/sources/{id}/list: removes the file of an uploaded
// list and its source, in one revision. It sends the tag of the read of
// GET /api/blocking in If-Match, and a key, whose command the server names by
// the id alone.
export function deleteList(
  id: string,
  { ifMatch, idempotencyKey, signal }: Guard,
  send?: typeof fetch,
): Promise<Result<Applied>> {
  const headers = { "if-match": ifMatch, "idempotency-key": idempotencyKey }
  return call(deleteListFile({ path: { id }, headers, signal, fetch: send }))
}

// The server takes no Idempotency-Key here, because a second refresh reads
// the list again, which is safe. The client sends the forgery token.
export async function refreshBlocklist(id: string, send?: typeof fetch): Promise<Result<PassAnswer>> {
  return passAnswer(await call(refreshBlocklistSource({ path: { id }, fetch: send })))
}

// The checksum is the `last_attempt.refused` of the source: the SHA-256 of
// the body that a gate refused.
export async function acceptBlocklist(id: string, checksum: string, send?: typeof fetch): Promise<Result<PassAnswer>> {
  return passAnswer(await call(acceptBlocklistSource({ path: { id }, body: { checksum }, fetch: send })))
}

// POST /api/blocking/refresh reads every source, one after the other. It
// takes no body and no Idempotency-Key. The client sends the forgery token.
export async function refreshAllBlocklists(send?: typeof fetch): Promise<Result<RunAnswer>> {
  const result: Result<unknown> = await call(refreshAll({ fetch: send }))
  if (!result.ok) return result
  const { data, etag } = result
  if (isRunning(data)) return { ok: true, data: { kind: "running" }, etag }
  if (isRun(data)) return { ok: true, data: { kind: "done", sources: data.sources }, etag }
  return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer holds no rows of a run") }
}

// call gives a 202 as a success, because 202 is a success of HTTP. Its
// body is a problem document, which a string `type` and the `status` 202
// tell from a SourceReport. A body that is neither, such as an empty one,
// gives a problem of the console, so no caller gets `done` with no source.
function passAnswer(result: Result<unknown>): Result<PassAnswer> {
  if (!result.ok) return result
  const { data, etag } = result
  if (isRunning(data)) return { ok: true, data: { kind: "running" }, etag }
  if (isReport(data)) return { ok: true, data: { kind: "done", source: data }, etag }
  return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer holds no report of a source") }
}

function isRunning(data: unknown): boolean {
  if (!isObject(data)) return false
  return typeof data.type === "string" && data.status === 202
}

// The fields that the page reads before anything else: the id names the
// row, and the state gives its word.
function isReport(data: unknown): data is SourceReport {
  return isObject(data) && typeof data.id === "string" && typeof data.state === "string"
}

// The fields that the summary reads: the id and the outcome of each row.
function isRun(data: unknown): data is { sources: SourceRun[] } {
  if (!isObject(data) || !Array.isArray(data.sources)) return false
  return data.sources.every((row) => isObject(row) && typeof row.id === "string" && typeof row.outcome === "string")
}

function isObject(data: unknown): data is Record<string, unknown> {
  return typeof data === "object" && data !== null && !Array.isArray(data)
}
