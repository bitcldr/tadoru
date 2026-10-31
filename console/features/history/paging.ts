// The pages of the History page. The first page holds the newest rows, and
// "Load older revisions" adds the page below the smallest revision loaded.
// The rules are in lib/older-pages.ts. The design is in
// docs/04-server/04-history.md.
import type { Result } from "../../lib/api/client.ts"
import type { Revision, RevisionsPage } from "../../lib/api/revisions.ts"
import { afterOlderPage, type Loaded, loadedPages, type Older, smallest } from "../../lib/older-pages.ts"
import { marksRunning } from "./view.ts"

// The most rows that the page asks for at a time. It is the default of the
// server too.
export const REVISIONS_PAGE = 200

// The first page asks for the newest rows.
export const FIRST_PAGE: RevisionsPage = { limit: REVISIONS_PAGE }

const number = (revision: Revision) => revision.revision

// The rows of the first page, with the older pages when they belong to it.
// A server that does not mark the running row is an older server of
// contract 2, with no pages: it gives the newest 200 rows only, so the page
// offers no older ones (ADR-034).
export function loaded(first: readonly Revision[], older: Older<Revision> | null): Loaded<Revision> {
  return loadedPages(first, older, marksRunning(first))
}

// The page below the rows loaded: the rows with a smaller revision than the
// smallest one loaded. With no rows, there is no page below.
export function olderPage(revisions: readonly Revision[]): RevisionsPage | null {
  const before = smallest(revisions, number)
  return before === null ? null : { before, limit: REVISIONS_PAGE }
}

// Adds the rows of an older page under the rows loaded (afterOlderPage).
export function afterOlder(
  first: readonly Revision[],
  before: Loaded<Revision>,
  result: Result<Revision[]>,
): Older<Revision> {
  return afterOlderPage(first, before, result, number)
}
