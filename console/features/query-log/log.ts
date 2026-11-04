// The rows that the query log holds, and the rules of the three reads that
// change them: the first page, the poll for newer rows, and "Load older
// queries". reads.ts runs them on the cache of queries. The paging rule
// itself is in paging.ts (ADR-019). A sort other than newest first pages
// with the cursor `before` of the server, and its poll only counts new rows.
import type { Queries, Query, QueryFilter } from "../../lib/api/queries.ts"
import { type LogFilters, newestFirst } from "../../lib/polling/log-filters.ts"
import {
  firstPage,
  mergeNewRows,
  type NewerRead,
  newerRead,
  type OlderRead,
  olderPage,
  type RowsState,
  takeNewer,
  takeOlder,
} from "./paging.ts"

// The cursors of a sort other than newest first. `before` reads the next page
// in the order of the sort, and is null after the last page. `after` reads the
// rows written since the last poll. `fresh` counts those rows: they do not
// join the table, because their place in the sort can be anywhere.
export type SortCursor = { before: string | null; after: string; fresh: number }

// `dropped` is the count of dropped rows that the first page gave.
// `complete` says that no older row is left in the range, or no next page of
// the sort. `cursor` is null while the rows come newest first. `origin` is
// one object per read of the first page: the poll, the count and the next
// pages keep it, and a new first page or a reset gives a new one. So "Show the
// newest" and "Sort again" replace the rows that they started from, whatever
// a poll or a next page changed in between, and never the rows of a reset.
export type LogState = RowsState & {
  dropped: number
  complete: boolean
  cursor: SortCursor | null
  origin: object
}

// A poll for newer rows. `newest` is the row that the read started after.
// `start` is the start of the range at the time of the poll, or null for the
// range "all".
export type NewerStep = { query: QueryFilter; read: NewerRead; newest: Query; start: number | null }

// A read of older rows. `oldest` is the row that the read started from.
// Under a sort, the read is the next page of the cursor `before`.
export type OlderStep =
  | { kind: "time"; query: QueryFilter; read: OlderRead; oldest: Query }
  | { kind: "cursor"; query: QueryFilter; before: string }

// A poll under a sort: the rows written since `after`.
export type CountStep = { query: QueryFilter; after: string }

// The rows of a first page. Newest first, a page that is not full holds every
// row of the range. Under a sort, an answer without `before` is the last page.
export function firstLog(answer: Queries, filters: LogFilters): LogState {
  const sorted = !newestFirst(filters)
  return {
    rows: answer.rows,
    pending: [],
    full: false,
    dropped: answer.dropped_in_range,
    complete: sorted ? !answer.before : answer.rows.length < answer.limit,
    cursor: sorted ? { before: answer.before ?? null, after: answer.after, fresh: 0 } : null,
    origin: {},
  }
}

// What the page shows around the rows: "No queries in this time range." and
// the button of the next page. Newest first, a page with no row is empty,
// and has no next page. Under a sort, an answer can hold no row and still
// carry `before`, so the button stays until the last page.
export function pageParts(state: LogState): { empty: boolean; next: boolean } {
  const none = state.rows.length === 0
  if (state.cursor === null) return { empty: none, next: !none && !state.complete }
  return { empty: none && state.complete, next: !state.complete }
}

// The newest row that the console holds: the newest pending row, or the top
// row of the table.
export function newestRow(state: LogState): Query | undefined {
  return state.pending[0] ?? state.rows[0]
}

// The poll for rows after the newest one. With no row, there is no such read,
// and the page reads the first page again.
export function newerQuery(state: LogState, filters: LogFilters, now: number): NewerStep | null {
  const newest = newestRow(state)
  const read = newerRead([...state.pending, ...state.rows])
  if (newest === undefined || read === null) {
    return null
  }
  const first = firstPage(filters, now)
  return { query: { ...first, from: read.from }, read, newest, start: first.from ?? null }
}

// The answer of a poll. `atTop` says that the reader sees the top of the
// table. If the table changed after the read started, such as by "Show the
// newest", the answer no longer fits, and nothing changes. At the top, the
// rows that the range no longer holds go, so an open page does not keep rows
// of hours ago, and does not grow without end. Further down, they stay under
// the reader.
export function applyNewer(state: LogState, step: NewerStep, answer: Queries, atTop: boolean): LogState {
  if (newestRow(state) !== step.newest) {
    return state
  }
  const full = answer.rows.length >= answer.limit
  const merged = mergeNewRows(state, { rows: takeNewer(answer.rows, step.read), full }, atTop)
  const { start } = step
  const rows = atTop && start !== null ? merged.rows.filter((row) => row.at >= start) : merged.rows
  // At the top, a full page replaces the rows, so older rows are left again.
  return { ...state, ...merged, rows, complete: full && atTop ? false : state.complete }
}

// What the next poll reads. With no row, it reads the first page. After a
// full poll further down, rows can be missing between the poll and the table.
// Another poll would read the same full page at each interval, so the poll
// waits until "Show the newest" reads the first page again. Under a sort, the
// poll reads the rows written since, to count them.
export type PollPlan =
  | { kind: "first"; query: QueryFilter }
  | { kind: "newer"; step: NewerStep }
  | { kind: "count"; step: CountStep }
  | { kind: "wait" }

export function pollPlan(state: LogState | null, filters: LogFilters, now: number): PollPlan {
  if (state?.full) return { kind: "wait" }
  if (state?.cursor) {
    const { after } = state.cursor
    return { kind: "count", step: { query: { ...firstPage(filters, now), after }, after } }
  }
  const step = state === null ? null : newerQuery(state, filters, now)
  return step === null ? { kind: "first", query: firstPage(filters, now) } : { kind: "newer", step }
}

// The answer of a poll under a sort adds its rows to the count. If another
// poll or a new first page moved `after` first, the answer no longer fits.
export function applyCount(state: LogState, step: CountStep, answer: Queries): LogState {
  const { cursor } = state
  if (cursor?.after !== step.after || (answer.after === step.after && answer.rows.length === 0)) {
    return state
  }
  return { ...state, cursor: { ...cursor, after: answer.after, fresh: cursor.fresh + answer.rows.length } }
}

// The read of the rows below the oldest one. It is null if there is no row,
// or if the range now starts after the oldest row, which happens when the
// page stays open for long. Under a sort, it is the page of `before`, and null
// after the last page.
export function olderQuery(state: LogState, filters: LogFilters, now: number): OlderStep | null {
  if (state.cursor) {
    const { before } = state.cursor
    return before === null ? null : { kind: "cursor", query: { ...firstPage(filters, now), before }, before }
  }
  const oldest = state.rows.at(-1)
  const read = olderPage(state.rows, filters.size)
  if (oldest === undefined || read === null) {
    return null
  }
  const query: QueryFilter = { ...firstPage(filters, now), to: read.to }
  if (query.from !== undefined && query.from > read.to) {
    return null
  }
  return { kind: "time", query, read, oldest }
}

// The answer of "Load older queries" goes below the rows. A page that is not
// full was the last one of the range. If the rows changed after the read
// started, the answer no longer fits, and nothing changes.
export function applyOlder(state: LogState, step: OlderStep, answer: Queries): LogState {
  if (step.kind === "cursor") {
    const { cursor } = state
    if (cursor?.before !== step.before) return state
    const before = answer.before ?? null
    return { ...state, rows: [...state.rows, ...answer.rows], complete: before === null, cursor: { ...cursor, before } }
  }
  if (state.rows.at(-1) !== step.oldest) {
    return state
  }
  return {
    ...state,
    rows: [...state.rows, ...takeOlder(answer.rows, step.read)],
    complete: answer.rows.length < answer.limit,
  }
}
