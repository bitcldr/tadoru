// GET /api/revisions, GET /api/revisions/{revision}/difference and POST
// /api/revisions/{revision}/rollback: list the revisions of the settings
// files, show what a rollback to one of them changes, and roll back. A
// rollback writes a new revision with the content of every settings file of
// the older one. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { changes, difference, revisions, rollback } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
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

// What one revision changed, with the value before it and the value after it, one page of files in the
// order of their paths. The server has it only while it keeps the revision and the one before it.
export type MadeChange = Gen.MadeChange
export type ChangedFile = Gen.ChangedFile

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

// One page of what the revision changed. A revision that the server no longer keeps gives a 404.
export function readChanges(
  revision: number,
  page: DifferencePage,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<MadeChange>> {
  return call(changes({ path: { revision }, query: page, signal, fetch: send }))
}

// A rollback has no body. The client sends the forgery token.
export function rollBack(revision: number, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  const headers = { "if-match": ifMatch, "idempotency-key": idempotencyKey }
  return call(rollback({ path: { revision }, headers, signal, fetch: send }))
}

// The most rows that a page of the list asks for at a time. It is the default of the server too.
export const REVISIONS_PAGE = 200

// The first page asks for the newest rows.
export const FIRST_PAGE: RevisionsPage = { limit: REVISIONS_PAGE }
