// The pages of the query log (ADR-053). The server walks the rows with the
// cursor `before`: the same `before` gives the same rows, and each row comes
// once across the pages of one walk. The console keeps the cursors that it
// saw, from the newest page to the page that shows.
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import type { QueryFilter } from "../../lib/api/queries.ts"
import { type LogFilters, newestFirst, RANGE_MS } from "../../lib/polling/log-filters.ts"

// The read of one page. `before` is null for the newest page. The newest
// page sends no `to`, so the server reads up to its own clock, and a browser
// clock behind the server does not hide the newest rows. `from` is the start
// of the range at `now`, the clock of the browser in epoch milliseconds. A
// sort other than newest first sends its `sort` and `order`. Newest first
// sends neither.
export function pageRead({ range, device, sort, order, size }: LogFilters, before: string | null, now: number) {
  const length = RANGE_MS[range]
  const read: QueryFilter = {}
  if (length !== null) read.from = now - length
  if (device !== null) read.device = device
  read.limit = size
  if (!newestFirst({ sort, order })) {
    read.sort = sort
    read.order = order
  }
  if (before !== null) read.before = before
  return read
}

// The cursors of the older pages of the walk, from the page under the newest
// one to the page that shows. The newest page has no cursor, so on the newest
// page the walk is empty.
export type Walk = readonly string[]

export const NEWEST: Walk = []

// "Older": the walk goes on with the `before` of the page that shows. It is
// null on the last page, which has no `before`.
export function olderWalk(walk: Walk, before: string | null): Walk | null {
  return before === null ? null : [...walk, before]
}

// "Newer": the walk takes its last page off. It is null on the newest page.
export function newerWalk(walk: Walk): Walk | null {
  return walk.length > 0 ? walk.slice(0, -1) : null
}

// What the problem of the page that shows does to the walk. A cursor that the
// server refused, such as after a restore of the query log, cannot go on: the
// newest page shows, and the log restarts. Any other problem keeps the walk.
export function afterProblem(walk: Walk, problem: Problem | null): { walk: Walk; restart: boolean } {
  const refused = walk.length > 0 && problem?.type === BAD_CURSOR_PROBLEM_TYPE
  return refused ? { walk: NEWEST, restart: true } : { walk, restart: false }
}
