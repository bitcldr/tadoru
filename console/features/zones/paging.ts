// The rule of the pages of the records of a zone, as pure functions. The
// design is in docs/06-serve/01-zones.md.
import type { Problem } from "../../lib/api/problem.ts"
import type { RecordsCursor, RecordsPage } from "../../lib/api/zones.ts"

// The first page asks with no `from` and no `version`.
export function firstPage(): RecordsCursor {
  return {}
}

// The page after this one, or null on the last page.
export function nextPage(page: RecordsPage): RecordsCursor | null {
  if (page.next === undefined) return null
  return { from: page.next, version: page.version }
}

// The most lines that the server sends in a page.
export const RECORDS_PAGE = 1000

// The number in "Load the next N records": the size of the page that came
// last, or the largest page before any came.
export function loadMoreCount(lastPage: number): number {
  return lastPage > 0 ? lastPage : RECORDS_PAGE
}

// A 409 of a page after the first says that the records moved since the first page. The reader
// starts again from the first page.
export function recordsMoved(problem: Problem | null): boolean {
  return problem?.status === 409
}
