// One page of the query log, and the rule of the poll (ADR-053). reads.ts
// runs the reads on the cache of queries, and paging.ts holds the walk of
// the pages. Only the newest page takes new rows, newest first, while the
// reader sees its top. Anywhere else the rows do not move, and the poll
// counts the new rows.
import type { Queries, Query, QueryFilter } from "../../lib/api/queries.ts"
import { type LogFilters, newestFirst } from "../../lib/polling/log-filters.ts"
import { pageRead } from "./paging.ts"

// The new rows since the newest page was read. `after` is the cursor of the
// next count. `more` says that a count filled a page, so more rows can wait,
// and the poll stops counting until the newest page reads again.
export type Fresh = { after: string; count: number; more: boolean }

// One page. `before` reads the next page, and is null on the last page.
// `dropped` is the count of rows that the server dropped in the range.
// `fresh` counts on the newest page only.
export type LogPage = { rows: readonly Query[]; before: string | null; dropped: number; fresh: Fresh }

export function firstLog(answer: Queries): LogPage {
  return {
    rows: answer.rows,
    before: answer.before ?? null,
    dropped: answer.dropped_in_range,
    fresh: { after: answer.after, count: 0, more: false },
  }
}

// What the page shows in place of the table, if it has no row: nothing on a
// page with rows, "empty" for no row in the range, "next" for a page with no
// row that still has a next one, and "end" for an older page past the last
// row. One answer reads 65,536 rows of the log at most, so a page can hold
// no row and still carry `before`.
export function pageParts(page: LogPage, newest: boolean): "rows" | "empty" | "next" | "end" {
  if (page.rows.length > 0) return "rows"
  if (page.before !== null) return "next"
  return newest ? "empty" : "end"
}

// A count of new rows: the rows written since `after`.
export type CountStep = { query: QueryFilter; after: string }

// Where the reader is: whether the newest page shows, and whether the reader
// sees the top of the table.
export type Place = { newest: boolean; atTop: boolean }

// What the next poll does. `first` reads the newest page again, `count`
// counts the rows written since, and `wait` reads nothing after a full count.
export type PollPlan = { kind: "first" } | { kind: "count"; step: CountStep } | { kind: "wait" }

export function pollPlan(newest: LogPage | undefined, filters: LogFilters, place: Place, now: number): PollPlan {
  if (newest === undefined || (newestFirst(filters) && place.newest && place.atTop)) return { kind: "first" }
  if (newest.fresh.more) return { kind: "wait" }
  const { after } = newest.fresh
  return { kind: "count", step: { query: { ...pageRead(filters, null, now), after }, after } }
}

// The answer of a count adds its rows to the count of the newest page. If the
// newest page read again, or another count moved `after` first, the answer no
// longer fits, and nothing changes. A full answer marks `more`.
export function applyCount(page: LogPage, step: CountStep, answer: Queries): LogPage {
  const { fresh } = page
  if (fresh.after !== step.after) return page
  const more = answer.rows.length >= answer.limit
  if (answer.after === step.after && answer.rows.length === 0) return page
  return { ...page, fresh: { after: answer.after, count: fresh.count + answer.rows.length, more } }
}
