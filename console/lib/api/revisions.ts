// GET /api/revisions and POST /api/revisions/{revision}/rollback: list the
// revisions of the settings files, and roll back to one of them. A rollback
// writes a new revision with the content of every settings file of the older
// one. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components, operations } from "./schema.d.ts"
import type { Applied, Guard } from "./settings.ts"

export type Revision = components["schemas"]["Revision"]

// One page of the list, as the query of the route. `before` asks for the
// rows with a smaller revision, and no `before` starts at the newest row.
// `limit` is from 1 to 1000, and the server takes 200 without it.
export type RevisionsPage = NonNullable<operations["revisions"]["parameters"]["query"]>

// One page, the newest first. An empty page is the end of the list. The
// answer has no ETag. Each row that made a generation carries its tag in
// `tag`, and the row of the revision that runs says `running`.
export function readRevisions(
  page: RevisionsPage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Revision[]>> {
  // A null asks for nothing, as an absent value does.
  const path = withQuery("/api/revisions", { before: page.before ?? undefined, limit: page.limit ?? undefined })
  return request<Revision[]>("GET", path, { signal }, send)
}

// A rollback has no body. request sends the forgery token.
export function rollBack(revision: number, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  const path = `/api/revisions/${encodeURIComponent(revision)}/rollback`
  return request<Applied>("POST", path, { ifMatch, idempotencyKey, signal }, send)
}
