// The pages of the History page, as pure functions. The first page holds
// the newest rows, and "Load older revisions" adds the page below the
// smallest revision loaded. The design is in docs/04-server/04-history.md.
import type { Result } from "../api/client.ts"
import type { Problem } from "../api/problem.ts"
import type { Revision, RevisionsPage } from "../api/revisions.ts"
import { marksRunning } from "./view.ts"

// The most rows that the page asks for at a time. It is the default of the
// server too.
export const REVISIONS_PAGE = 200

// The first page asks for the newest rows.
export const FIRST_PAGE: RevisionsPage = { limit: REVISIONS_PAGE }

// The older pages loaded under one first page: every row loaded, whether an
// older page has reached the end of the list, and the problem of the last
// older page that failed. `first` is the first page that they belong to. A
// new read of the first page leaves them, so the list starts again at the
// top.
export type Older = { first: readonly Revision[]; revisions: Revision[]; oldest: boolean; problem: Problem | null }

// What the table shows. `more` offers "Load older revisions". `oldest` says
// that an older page reached the end of the list, so the oldest revision is
// loaded.
export type Loaded = { revisions: readonly Revision[]; more: boolean; oldest: boolean; problem: Problem | null }

// The rows of the first page, with the older pages when they belong to it.
// A server that does not mark the running row is an older server of
// contract 2, with no pages: it gives the newest 200 rows only, so the page
// offers no older ones (ADR-034).
export function loaded(first: readonly Revision[], older: Older | null): Loaded {
  const paged = marksRunning(first)
  if (older === null || older.first !== first) {
    return { revisions: first, more: paged && first.length > 0, oldest: false, problem: null }
  }
  return { revisions: older.revisions, more: paged && !older.oldest, oldest: older.oldest, problem: older.problem }
}

// The page below the rows loaded: the rows with a smaller revision than the
// smallest one loaded. With no rows, there is no page below.
export function olderPage(revisions: readonly Revision[]): RevisionsPage | null {
  if (revisions.length === 0) return null
  const smallest = Math.min(...revisions.map((revision) => revision.revision))
  return { before: smallest, limit: REVISIONS_PAGE }
}

// Adds the rows of an older page under the rows loaded. A row that is
// already there does not come twice. The server promises only that an empty
// page ends the list, so a short page does not end it. A page with no new
// row ends it too, because asking again would give the same rows. A failed
// page keeps the rows loaded, with its problem, so the user can ask again.
export function afterOlder(first: readonly Revision[], before: Loaded, result: Result<Revision[]>): Older {
  if (!result.ok) return { first, revisions: [...before.revisions], oldest: before.oldest, problem: result.problem }
  const known = new Set(before.revisions.map((revision) => revision.revision))
  const added = result.data.filter((revision) => !known.has(revision.revision))
  return { first, revisions: [...before.revisions, ...added], oldest: added.length === 0, problem: null }
}
