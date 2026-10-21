// GET /api/revisions and POST /api/revisions/{revision}/rollback: list the
// revisions of the settings files, and roll back to one of them. A rollback
// writes a new revision with the content of every settings file of the older
// one. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"
import type { Applied, Guard } from "./settings.ts"

export type Revision = components["schemas"]["Revision"]

// The newest first, at most 200. The answer has no ETag. Each row that made
// a generation carries its tag in `tag`.
export function readRevisions(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Revision[]>> {
  return request<Revision[]>("GET", "/api/revisions", { signal }, send)
}

// A rollback has no body. request sends the forgery token.
export function rollBack(revision: number, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  const path = `/api/revisions/${encodeURIComponent(revision)}/rollback`
  return request<Applied>("POST", path, { ifMatch, idempotencyKey, signal }, send)
}
