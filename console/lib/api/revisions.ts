// GET /api/revisions, GET /api/revisions/{revision}/difference and POST
// /api/revisions/{revision}/rollback: list the revisions of the settings
// files, show what a rollback to one of them changes, and roll back. A
// rollback writes a new revision with the content of every settings file of
// the older one. Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { difference, revisions, rollback } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import type { Applied, Guard } from "./settings.ts"

export type Revision = Gen.Revision

// The files and the settings that a revision changed, by name and with no
// value. A row from an older server, or a change refused before it built a
// set of files, has none.
export type Changes = Gen.Changes
export type FileChange = Gen.FileChange

// What a rollback to a revision changes now, one page of files in the order
// of their paths. `tag` is the entity tag of the running revision, which a
// rollback after the preview sends in If-Match.
export type Difference = Gen.Difference
export type FileDifference = Gen.FileDifference

// One page of the preview: `after` is the `next` of the page before, and
// `limit` is from 1 to 1000.
export type DifferencePage = NonNullable<Gen.DifferenceData["query"]>

// One page of the list, as the query of the route. `before` asks for the
// rows with a smaller revision, and no `before` starts at the newest row.
// `limit` is from 1 to 1000, and the server takes 200 without it.
export type RevisionsPage = NonNullable<Gen.RevisionsData["query"]>

// One page, the newest first. An empty page is the end of the list. The
// answer has no ETag. Each row that made a generation carries its tag in
// `tag`, and the row of the revision that runs says `running`.
export function readRevisions(
  page: RevisionsPage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Revision[]>> {
  return call(revisions({ query: page, signal, fetch: send }))
}

// One page of what a rollback to the revision changes. The answer has no
// ETag. The tag of the running revision is in the body.
export function readDifference(
  revision: number,
  page: DifferencePage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Difference>> {
  return call(difference({ path: { revision }, query: page, signal, fetch: send }))
}

// A rollback has no body. The client sends the forgery token.
export function rollBack(revision: number, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  const headers = { "if-match": ifMatch, "idempotency-key": idempotencyKey }
  return call(rollback({ path: { revision }, headers, signal, fetch: send }))
}

// The most rows that a page of the list asks for at a time. It is the default of the server too.
// The History page and the header of a settings form ask for it.
export const REVISIONS_PAGE = 200

// The first page asks for the newest rows.
export const FIRST_PAGE: RevisionsPage = { limit: REVISIONS_PAGE }

// The newest revisions, for the who and the summary of the header of a settings form: one read of
// the first page, under a key of its own. The History page lists the pages under
// `["revisions", "list"]`, an infinite query of another shape, so the two never share an entry.
export function newestRevisionsQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.newestRevisions,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readRevisions(FIRST_PAGE, signal, send)),
  }
}
