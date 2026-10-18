// GET /api/blocking/sources, and the refresh and accept of one source. A
// server that keeps no lists answers 503. Tests give their own fetch as the
// last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type SourceReport = components["schemas"]["SourceReport"]

// The answer of a refresh or an accept. `done` holds the report of the
// source after the pass. `running` means that the pass took longer than the
// 20 seconds that the server waits, and goes on.
export type PassAnswer = { kind: "done"; source: SourceReport } | { kind: "running"; detail?: string }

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
// tell from a SourceReport.
function passAnswer(result: Result<unknown>): Result<PassAnswer> {
  if (!result.ok) return result
  const { data, etag } = result
  if (isRunning(data)) {
    const answer: PassAnswer =
      typeof data.detail === "string" ? { kind: "running", detail: data.detail } : { kind: "running" }
    return { ok: true, data: answer, etag }
  }
  return { ok: true, data: { kind: "done", source: data as SourceReport }, etag }
}

function isRunning(data: unknown): data is { type: string; status: 202; detail?: unknown } {
  if (typeof data !== "object" || data === null) return false
  const body = data as Record<string, unknown>
  return typeof body.type === "string" && body.status === 202
}
