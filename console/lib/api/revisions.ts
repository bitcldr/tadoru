// GET /api/revisions, GET /api/revisions/{revision}/difference and POST
// /api/revisions/{revision}/rollback: list the revisions of the settings
// files, show what a rollback to one of them changes, and roll back. A
// rollback writes a new revision with the content of every settings file of
// the older one. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components, operations } from "./schema.d.ts"
import type { Applied, Guard } from "./settings.ts"

export type Revision = components["schemas"]["Revision"]

// The files and the settings that a revision changed, by name and with no
// value. A row from an older server, or a change refused before it built a
// set of files, has none.
export type Changes = components["schemas"]["Changes"]

// What a rollback to a revision changes now, one page of files in the order
// of their paths. `tag` is the entity tag of the running revision, which a
// rollback after the preview sends in If-Match.
export type Difference = components["schemas"]["Difference"]

// One page of the preview: `after` is the `next` of the page before, and
// `limit` is from 1 to 1000.
export type DifferencePage = NonNullable<operations["difference"]["parameters"]["query"]>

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
  const path = withQuery("/api/revisions", page)
  return request<Revision[]>("GET", path, { signal }, send)
}

// One page of what a rollback to the revision changes. The answer has no
// ETag. The tag of the running revision is in the body.
export function readDifference(
  revision: number,
  page: DifferencePage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Difference>> {
  const path = withQuery(`/api/revisions/${encodeURIComponent(revision)}/difference`, page)
  return request<Difference>("GET", path, { signal }, send)
}

// A rollback has no body. request sends the forgery token.
export function rollBack(revision: number, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  const path = `/api/revisions/${encodeURIComponent(revision)}/rollback`
  return request<Applied>("POST", path, { ifMatch, idempotencyKey, signal }, send)
}
