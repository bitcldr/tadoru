// The pages of the query log (ADR-053). The server walks the rows with the
// cursor `before`: the same `before` gives the same rows, and each row comes
// once across the pages of one walk. The walk itself is in lib/page-walk.ts.
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import type { QueryFilter } from "../../lib/api/queries.ts"
import { NEWEST, type Walk } from "../../lib/page-walk.ts"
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

// What the problem of the page that shows does to the walk. A cursor that the
// server refused, such as after a restore of the query log, cannot go on: the
// newest page shows, and the log restarts. Any other problem keeps the walk.
export function afterProblem(walk: Walk, problem: Problem | null): { walk: Walk; restart: boolean } {
  const refused = walk.length > 0 && problem?.type === BAD_CURSOR_PROBLEM_TYPE
  return refused ? { walk: NEWEST, restart: true } : { walk, restart: false }
}
