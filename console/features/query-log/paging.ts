// The pages of the query log (ADR-053). The server walks the rows with the
// cursor `before`: the same `before` gives the same rows, and each row comes
// once across the pages of one walk. The walk itself is in lib/page-walk.ts.
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import type { QueryFilter } from "../../lib/api/queries.ts"
import { NEWEST, type Walk } from "../../lib/page-walk.ts"
import { typeNumber } from "../../lib/query-rows.ts"
import { type LogFilters, type LogResult, newestFirst, RANGE_MS } from "../../lib/polling/log-filters.ts"

// The read of one page. `before` is null for the newest page. The newest
// page sends no `to`, so the server reads up to its own clock, and a browser
// clock behind the server does not hide the newest rows. `from` is the start
// of the range at `now`, the clock of the browser in epoch milliseconds. A
// sort other than newest first sends its `sort` and `order`. Newest first
// sends neither. Each filter goes with every page and every count, so the
// server filters the rows, never the browser (ADR-015).
export function pageRead(filters: LogFilters, before: string | null, now: number) {
  const { range, device, sort, order, size } = filters
  const length = RANGE_MS[range]
  const read: QueryFilter = {}
  if (length !== null) read.from = now - length
  if (device !== null) read.device = device
  if (filters.name !== null) read.nameContains = filters.name
  if (filters.type !== null) read.types = typeRead(filters.type)
  if (filters.result !== null) Object.assign(read, RESULT_READS[filters.result])
  if (filters.code !== null) read.codes = [filters.code]
  if (filters.policy !== null) read.policies = [filters.policy]
  if (filters.group !== null) read.group = filters.group
  read.limit = size
  if (!newestFirst({ sort, order })) {
    read.sort = sort
    read.order = order
  }
  if (before !== null) read.before = before
  return read
}

// The type by its number, which the server reads whatever its name. A name
// that QUERY_TYPES does not hold never comes, because the address refuses it.
function typeRead(type: string): string[] {
  const number = typeNumber(type)
  return number === null ? [] : [`${number}`]
}

// Whether the server refused the part of the name of a read. The page checks
// each other filter against a closed list or as an address, and the text by
// the rules of the server, so a bad request of a read with a part of a name
// names that text. Its words then show under the field.
export function nameRefused(filters: LogFilters, problem: Problem | null): boolean {
  return filters.name !== null && problem?.status === 400 && problem.type === BAD_REQUEST_PROBLEM_TYPE
}

const BAD_REQUEST_PROBLEM_TYPE = "/problems/bad-request"

// What each result word asks of the server, by the rules of resultOf in
// lib/query-rows.ts: a failed answer is not blocked, and has a code other than
// NOERROR and NXDOMAIN. So each word but Blocked and Failed leaves the failed
// answers out. The server has no filter by the kind of a row, so a dynamic
// update, whose source is local, comes under Local.
const RESULT_READS: Readonly<Record<LogResult, QueryFilter>> = {
  answered: { sources: ["forwarded", "recursed"], failure: false },
  cached: { sources: ["cache"], failure: false },
  local: { sources: ["local", "synthesized"], failure: false },
  blocked: { sources: ["blocked"] },
  failed: { failure: true },
  stale: { sources: ["stale"], failure: false },
}

// What the problem of the page that shows does to the walk. A cursor that the
// server refused, such as after a restore of the query log, cannot go on: the
// newest page shows, and the log restarts. Any other problem keeps the walk.
export function afterProblem(walk: Walk, problem: Problem | null): { walk: Walk; restart: boolean } {
  const refused = walk.length > 0 && problem?.type === BAD_CURSOR_PROBLEM_TYPE
  return refused ? { walk: NEWEST, restart: true } : { walk, restart: false }
}
