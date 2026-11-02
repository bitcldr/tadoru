// The rule of the pages of the records of a zone, as pure functions. The
// design is in docs/06-serve/01-zones.md.
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { RecordLine, RecordsCursor, RecordsPage } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"

export type PageStep =
  | { kind: "loaded"; records: RecordLine[]; next: RecordsCursor | null }
  | { kind: "restart"; records: RecordLine[]; next: RecordsCursor; notice: Phrase }
  | { kind: "failed"; records: RecordLine[]; problem: Problem }

// The first page asks with no `from` and no `version`.
export function firstPage(): RecordsCursor {
  return {}
}

// The page after this one, or null on the last page.
export function nextPage(page: RecordsPage): RecordsCursor | null {
  if (page.next === undefined) return null
  return { from: page.next, version: page.version }
}

// Adds the lines of a page to the lines loaded. A 409 says that the records
// moved, so the lines go and the first page is next, with a line that says
// why.
export function afterPage(loaded: readonly RecordLine[], result: Result<RecordsPage>): PageStep {
  if (result.ok) return { kind: "loaded", records: [...loaded, ...result.data.records], next: nextPage(result.data) }
  if (result.problem.status === 409) {
    return { kind: "restart", records: [], next: firstPage(), notice: { key: "zones.recordsMoved", values: {} } }
  }
  return { kind: "failed", records: [...loaded], problem: result.problem }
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
