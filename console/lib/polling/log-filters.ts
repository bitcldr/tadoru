// The filters of the query log and their place in the query string. The
// server filters by time and device only today. The name, type and result
// filters wait for a later server (request D4, ADR-015). probeView in
// ../api/capabilities.ts gives what the bar shows for each one.
import type { Probe } from "../api/capabilities.ts"
import { DAY_MS, floorToUtcHour, HOUR_MS } from "../hours.ts"

export type LogRange = "1h" | "24h" | "7d" | "30d" | "all"

export const LOG_RANGES: readonly LogRange[] = ["1h", "24h", "7d", "30d", "all"]

// The length of each range in milliseconds. "all" has no start.
export const RANGE_MS: Readonly<Record<LogRange, number | null>> = {
  "1h": HOUR_MS,
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  "30d": 30 * DAY_MS,
  all: null,
}

// What the server sorts the rows by: the time of the query, or the time that
// its answer took. `desc` gives the newest or the slowest first.
export type LogSort = "time" | "duration"
export type LogOrder = "desc" | "asc"

const LOG_SORTS: readonly LogSort[] = ["time", "duration"]
const LOG_ORDERS: readonly LogOrder[] = ["desc", "asc"]

// The counts of rows on one page that the user can pick, and the default
// (ADR-053).
export const PAGE_SIZES = [50, 100, 250] as const
export type PageSize = (typeof PAGE_SIZES)[number]
const DEFAULT_SIZE: PageSize = 100

// The filters of the page. `device` is the text of `?device=`, or `null` for
// any device. The page checks it with `isAddress` of
// features/query-log/address.ts before a read. `size` is the count of rows
// on one page.
export type LogFilters = { range: LogRange; device: string | null; sort: LogSort; order: LogOrder; size: PageSize }

// The search of the query log, for its route: `?range=`, `?device=`,
// `?sort=`, `?order=` and `?size=`. A key that the address does not hold, a
// value that the page does not know and an empty device stay out, so the page
// applies its default. The router keeps each value as text, so the size is
// text too.
export type LogSearch = {
  range?: LogRange
  device?: string
  sort?: LogSort
  order?: LogOrder
  size?: `${PageSize}`
}

export function logSearch(search: Record<string, unknown>): LogSearch {
  const range = LOG_RANGES.find((each) => each === search.range)
  const device = typeof search.device === "string" && search.device !== "" ? search.device : undefined
  const sort = LOG_SORTS.find((each) => each === search.sort)
  const order = LOG_ORDERS.find((each) => each === search.order)
  const size = PAGE_SIZES.map((each) => `${each}` as const).find((each) => each === search.size)
  return {
    ...(range === undefined ? {} : { range }),
    ...(device === undefined ? {} : { device }),
    ...(sort === undefined ? {} : { sort }),
    ...(order === undefined ? {} : { order }),
    ...(size === undefined ? {} : { size }),
  }
}

// The filters of the page. No range gives the last hour, no device gives any
// device, the rows come newest first, and a page holds 100 rows.
export function parseFilters({ range, device, sort, order, size }: LogSearch): LogFilters {
  return {
    range: range ?? "1h",
    device: device ?? null,
    sort: sort ?? "time",
    order: order ?? "desc",
    size: PAGE_SIZES.find((each) => `${each}` === size) ?? DEFAULT_SIZE,
  }
}

// Whether the rows come newest first, the default. Only that order takes new
// rows into the newest page (ADR-053). Any other order only counts them.
export function newestFirst({ sort, order }: Pick<LogFilters, "sort" | "order">): boolean {
  return sort === "time" && order === "desc"
}

// The sort after a click on the head of the column `sort`. The column that
// sorts turns its order round. Another column sorts from the top: the newest
// or the slowest first.
export function nextSort(
  filters: Pick<LogFilters, "sort" | "order">,
  sort: LogSort,
): Pick<LogFilters, "sort" | "order"> {
  if (filters.sort !== sort) return { sort, order: "desc" }
  return { sort, order: filters.order === "desc" ? "asc" : "desc" }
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

// The link target of the query log with these filters. The defaults, the
// last hour, any device, newest first and 100 rows a page, stay out of the
// query string. A link that names no sort gives newest first.
export function logHref({
  range,
  device,
  sort,
  order,
  size,
}: Pick<LogFilters, "range" | "device"> & Partial<LogFilters>) {
  const search: LogSearch = {}
  if (range !== "1h") search.range = range
  if (device !== null) search.device = device
  if (sort !== undefined && sort !== "time") search.sort = sort
  if (order !== undefined && order !== "desc") search.order = order
  if (size !== undefined && size !== DEFAULT_SIZE) search.size = `${size}`
  return { to: "/queries/", search } as const
}

// The filters that wait for the server. Each probe guesses the name of its
// parameter.
export type WaitingFilter = "name" | "type" | "result"

export const FILTER_PROBES: Readonly<Record<WaitingFilter, Probe>> = {
  name: { kind: "parameter", method: "GET", path: "/api/queries", name: "name" },
  type: { kind: "parameter", method: "GET", path: "/api/queries", name: "qtype" },
  result: { kind: "parameter", method: "GET", path: "/api/queries", name: "rcode" },
}
