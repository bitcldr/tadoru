// GET /api/blocking/sources, and the refresh and accept of one source. A
// server that keeps no lists answers 503. Tests give their own fetch as the
// last parameter.
import { type Result, request } from "./client.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"
import type { components } from "./schema.d.ts"

export type SourceReport = components["schemas"]["SourceReport"]

// The answer of a refresh or an accept. `done` holds the report of the
// source after the pass. `running` means that the pass took longer than the
// 20 seconds that the server waits, and goes on.
export type PassAnswer = { kind: "done"; source: SourceReport } | { kind: "running" }

export function readBlocklists(signal?: AbortSignal, send?: typeof fetch): Promise<Result<SourceReport[]>> {
  return request<SourceReport[]>("GET", "/api/blocking/sources", { signal }, send)
}

// The server takes no Idempotency-Key here, because a second refresh reads
// the list again, which is safe. request sends the forgery token.
export async function refreshBlocklist(id: string, send?: typeof fetch): Promise<Result<PassAnswer>> {
  return passAnswer(await request<unknown>("POST", `${sourcePath(id)}/refresh`, {}, send))
}

// The checksum is the `last_attempt.refused` of the source: the SHA-256 of
// the body that a gate refused.
export async function acceptBlocklist(id: string, checksum: string, send?: typeof fetch): Promise<Result<PassAnswer>> {
  return passAnswer(await request<unknown>("POST", `${sourcePath(id)}/accept`, { body: { checksum } }, send))
}

function sourcePath(id: string): string {
  return `/api/blocking/sources/${encodeURIComponent(id)}`
}

// request gives a 202 as a success, because 202 is a success of HTTP. Its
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

function isObject(data: unknown): data is Record<string, unknown> {
  return typeof data === "object" && data !== null && !Array.isArray(data)
}
