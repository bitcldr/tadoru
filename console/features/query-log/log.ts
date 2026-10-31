// The rows that the query log holds, and the three reads that change them:
// the first page, the poll for newer rows, and "Load older queries". The
// paging rule itself is in paging.ts (ADR-019).
import type { Queries, Query, QueryFilter } from "../../lib/api/queries.ts"
import { nextPanel, type Outcome, type Panel } from "../../lib/polling/panel.ts"
import type { LogFilters } from "../../lib/polling/log-filters.ts"
import {
  firstPage,
  mergeNewRows,
  type NewerRead,
  newerRead,
  type OlderRead,
  olderPage,
  PAGE_SIZE,
  type RowsState,
  takeNewer,
  takeOlder,
} from "./paging.ts"

// `dropped` is the count of dropped rows that the first page gave.
// `complete` says that no older row is left in the range.
export type LogState = RowsState & { dropped: number; complete: boolean }

// A poll for newer rows. `newest` is the row that the read started after.
// `start` is the start of the range at the time of the poll, or null for the
// range "all".
export type NewerStep = { query: QueryFilter; read: NewerRead; newest: Query; start: number | null }

// A read of older rows. `oldest` is the row that the read started from.
export type OlderStep = { query: QueryFilter; read: OlderRead; oldest: Query }

// The rows of a first page. A page that is not full holds every row of the
// range.
export function firstLog(answer: Queries): LogState {
  return {
    rows: answer.rows,
    pending: [],
    full: false,
    dropped: answer.dropped_in_range,
    complete: answer.rows.length < PAGE_SIZE,
  }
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
  const full = answer.rows.length >= PAGE_SIZE
  const merged = mergeNewRows(state, { rows: takeNewer(answer.rows, step.read), full }, atTop)
  const { start } = step
  const rows = atTop && start !== null ? merged.rows.filter((row) => row.at >= start) : merged.rows
  // At the top, a full page replaces the rows, so older rows are left again.
  return { ...state, ...merged, rows, complete: full && atTop ? false : state.complete }
}

// What the next poll reads. With no row, it reads the first page. After a
// full poll further down, rows can be missing between the poll and the table.
// Another poll would read the same full page at each interval, so the poll
// waits until "Show the newest" reads the first page again.
export type PollPlan = { kind: "first"; query: QueryFilter } | { kind: "newer"; step: NewerStep } | { kind: "wait" }

export function pollPlan(state: LogState | null, filters: LogFilters, now: number): PollPlan {
  if (state?.full) return { kind: "wait" }
  const step = state === null ? null : newerQuery(state, filters, now)
  return step === null ? { kind: "first", query: firstPage(filters, now) } : { kind: "newer", step }
}

// The answer of a poll, on the panel of the page. A failure keeps the rows,
// and the poll bar names it. A first page, or a poll of a panel that has no
// rows yet, gives the first rows.
export function applyPoll(
  panel: Panel<LogState>,
  plan: Exclude<PollPlan, { kind: "wait" }>,
  result: Outcome<Queries>,
  atTop: boolean,
): Panel<LogState> {
  if (!result.ok) return nextPanel(panel, result)
  if (plan.kind === "first" || panel.data === null) return nextPanel(panel, { ok: true, data: firstLog(result.data) })
  return nextPanel(panel, { ok: true, data: applyNewer(panel.data, plan.step, result.data, atTop) })
}

// The read of the rows below the oldest one. It is null if there is no row,
// or if the range now starts after the oldest row, which happens when the
// page stays open for long.
export function olderQuery(state: LogState, filters: LogFilters, now: number): OlderStep | null {
  const oldest = state.rows.at(-1)
  const read = olderPage(state.rows)
  if (oldest === undefined || read === null) {
    return null
  }
  const query: QueryFilter = { ...firstPage(filters, now), to: read.to }
  if (query.from !== undefined && query.from > read.to) {
    return null
  }
  return { query, read, oldest }
}

// The answer of "Load older queries" goes below the rows. A page that is not
// full was the last one of the range. If the rows changed after the read
// started, the answer no longer fits, and nothing changes.
export function applyOlder(state: LogState, step: OlderStep, answer: Queries): LogState {
  if (state.rows.at(-1) !== step.oldest) {
    return state
  }
  return {
    ...state,
    rows: [...state.rows, ...takeOlder(answer.rows, step.read)],
    complete: answer.rows.length < PAGE_SIZE,
  }
}
