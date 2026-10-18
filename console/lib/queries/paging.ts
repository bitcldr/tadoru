// The paging rule of the query log, and the merge of new rows (ADR-019).
// The server sends rows in the order `at DESC, rowid DESC`, and has no cursor
// (request D5). So each read keeps one millisecond of overlap with the rows
// that the console holds, and skips the known rows of that millisecond.
import type { Query, QueryFilter } from "../api/queries.ts"
import { DAY_MS, floorToUtcHour, HOUR_MS } from "../hours.ts"

// The most rows that the server sends in one answer.
export const PAGE_SIZE = 1000

export type LogRange = "1h" | "24h" | "7d" | "all"

export const LOG_RANGES: readonly LogRange[] = ["1h", "24h", "7d", "all"]

// The length of each range in milliseconds. "all" has no start.
const RANGE_MS: Readonly<Record<LogRange, number | null>> = {
  "1h": HOUR_MS,
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  all: null,
}

// The filters of the page. `device` is the text of `?device=`, or `null` for
// any device. The page checks it with `isAddress` before a read.
export type LogFilters = { range: LogRange; device: string | null }

// The part of the query string that the page reads. `URLSearchParams` and the
// search params of Next.js both have it.
export type SearchParams = { get(name: string): string | null }

// `?range=` and `?device=`. Another range, or none, gives the last hour.
export function parseFilters(params: SearchParams): LogFilters {
  const range = LOG_RANGES.find((each) => each === params.get("range")) ?? "1h"
  const device = params.get("device")
  return { range, device: device === null || device === "" ? null : device }
}

// The first page. It sends no `to`, so the server reads up to its own clock,
// and a browser clock behind the server does not hide the newest rows. `now`
// is the clock of the browser in epoch milliseconds.
export function firstPage({ range, device }: LogFilters, now: number): QueryFilter {
  const length = RANGE_MS[range]
  const read: QueryFilter = {}
  if (length !== null) {
    read.from = now - length
  }
  if (device !== null) {
    read.device = device
  }
  read.limit = PAGE_SIZE
  return read
}

// The span of a range up to `now`, for a read of the counts of the server,
// such as the top devices that the device field offers. The server counts
// whole hours, from the first bucket that starts at or after `from`. So
// `from` goes down to the start of its UTC hour, and the counts hold the
// whole range. "all" starts at 0.
export function logSpan(range: LogRange, now: number): { from: number; to: number } {
  const length = RANGE_MS[range]
  if (length === null) return { from: 0, to: now }
  return { from: floorToUtcHour(now - length), to: now }
}

// The address of the query log with these filters. The defaults, the last
// hour and any device, stay out of the query string.
export function logHref({ range, device }: LogFilters): string {
  const params = new URLSearchParams()
  if (range !== "1h") params.set("range", range)
  if (device !== null) params.set("device", device)
  const query = params.toString()
  return query === "" ? "/queries/" : `/queries/?${query}`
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

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/

// Each part of an IPv6 address is one to four hex digits. One `::` stands for
// one or more parts of zero. The last two parts can be an IPv4 address, only
// at the end of the text, so never before the `::`.
function isIpv6(text: string): boolean {
  const halves = text.split("::")
  if (halves.length > 2) {
    return false
  }
  const parts = halves.flatMap((half) => (half === "" ? [] : half.split(":")))
  const last = halves.at(-1) === "" ? -1 : parts.length - 1
  let count = 0
  for (const [index, part] of parts.entries()) {
    if (index === last && IPV4.test(part)) {
      count += 2
    } else if (/^[\da-f]{1,4}$/i.test(part)) {
      count += 1
    } else {
      return false
    }
  }
  return halves.length === 2 ? count < 8 : count === 8
}

// Whether `text` is one IPv4 or IPv6 address, which the server takes as
// `client`. A zone, a port, a prefix and a space are not part of an address.
export function isAddress(text: string): boolean {
  return IPV4.test(text) || (text.includes(":") && isIpv6(text))
}
