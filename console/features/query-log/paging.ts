// The paging rule of the query log, and the merge of new rows (ADR-019).
// The server sends rows in the order `at DESC, rowid DESC`, and has no cursor
// (request D5). So each read keeps one millisecond of overlap with the rows
// that the console holds, and skips the known rows of that millisecond.
import type { Query, QueryFilter } from "../../lib/api/queries.ts"
import { type LogFilters, newestFirst, RANGE_MS } from "../../lib/polling/log-filters.ts"

// The most rows that the server sends in one answer.
export const PAGE_SIZE = 1000

// The first page. It sends no `to`, so the server reads up to its own clock,
// and a browser clock behind the server does not hide the newest rows. `now`
// is the clock of the browser in epoch milliseconds. A sort other than newest
// first sends its `sort` and `order`. Newest first sends neither, as before.
export function firstPage({ range, device, sort, order }: LogFilters, now: number): QueryFilter {
  const length = RANGE_MS[range]
  const read: QueryFilter = {}
  if (length !== null) {
    read.from = now - length
  }
  if (device !== null) {
    read.device = device
  }
  read.limit = PAGE_SIZE
  if (!newestFirst({ sort, order })) {
    read.sort = sort
    read.order = order
  }
  return read
}

// A read of older rows: `to` is the `at` of the oldest known row, inside the
// range. `skip` counts the known rows of that millisecond.
export type OlderRead = { to: number; skip: number }

// A read of newer rows: `from` is the `at` of the newest known row, with no
// `to`. `skip` counts the known rows of that millisecond.
export type NewerRead = { from: number; skip: number }

// The read after `rows`, which are newest first. The server sends the rows of
// one millisecond in a fixed order, so the first `skip` rows of that
// millisecond are the rows that the console holds. If the console holds a full
// page of that millisecond, no read with the same `to` can give a new row. The
// read then moves one millisecond back, and the rest of that millisecond is
// lost until a cursor exists.
export function olderPage(rows: readonly Query[], limit: number = PAGE_SIZE): OlderRead | null {
  const oldest = rows.at(-1)
  if (oldest === undefined) {
    return null
  }
  const skip = rows.filter((each) => each.at === oldest.at).length
  return skip >= limit ? { to: oldest.at - 1, skip: 0 } : { to: oldest.at, skip }
}

// The rows of an older read that the console does not hold. The known rows of
// the millisecond `to` come first in the answer.
export function takeOlder(answer: readonly Query[], { to, skip }: OlderRead): Query[] {
  let known = 0
  while (known < skip && answer[known]?.at === to) {
    known += 1
  }
  return answer.slice(known)
}

// The poll for new rows after `rows`, which are newest first. The page gives
// the pending rows first, so the poll starts after the newest of all.
export function newerRead(rows: readonly Query[]): NewerRead | null {
  const newest = rows[0]
  if (newest === undefined) {
    return null
  }
  return { from: newest.at, skip: rows.filter((each) => each.at === newest.at).length }
}

// The rows of a poll that the console does not hold. A new row of the
// millisecond `from` has a larger rowid, so the known rows come last.
export function takeNewer(answer: readonly Query[], { from, skip }: NewerRead): Query[] {
  let end = answer.length
  while (answer.length - end < skip && answer[end - 1]?.at === from) {
    end -= 1
  }
  return answer.slice(0, end)
}

// The rows of the table. `pending` holds new rows that wait for the reader,
// newest first. `full` says that a poll answered a full page further down, so
// rows between the poll and the table can be missing.
export type RowsState = { rows: readonly Query[]; pending: readonly Query[]; full: boolean }

// The new rows of a poll. `full` says that the answer was a full page.
export type FreshRows = { rows: readonly Query[]; full: boolean }

// At the top, the new rows go above the others, and a full page becomes the
// new first page. Further down, the table does not move under the reader: the
// new rows wait in `pending`, and a full page marks `full`. The page then
// offers to read the first page again.
export function mergeNewRows(state: RowsState, fresh: FreshRows, atTop: boolean): RowsState {
  if (fresh.full) {
    return atTop ? { rows: fresh.rows, pending: [], full: false } : { rows: state.rows, pending: [], full: true }
  }
  if (fresh.rows.length === 0) {
    return state
  }
  if (atTop) {
    return { rows: [...fresh.rows, ...state.pending, ...state.rows], pending: [], full: false }
  }
  return { rows: state.rows, pending: [...fresh.rows, ...state.pending], full: state.full }
}

// "Show them": the rows that waited go on top.
export function showPending(state: RowsState): RowsState {
  return { rows: [...state.pending, ...state.rows], pending: [], full: state.full }
}
