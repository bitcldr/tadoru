// The filters of the query log and their place in the query string. The
// server filters by time and device only today. The name, type and result
// filters wait for a later server (request D4, ADR-015). probeView in
// ../api/capabilities.ts gives what the bar shows for each one.
import type { Probe } from "../api/capabilities.ts"
import { DAY_MS, floorToUtcHour, HOUR_MS } from "../hours.ts"

export type LogRange = "1h" | "24h" | "7d" | "all"

export const LOG_RANGES: readonly LogRange[] = ["1h", "24h", "7d", "all"]

// The length of each range in milliseconds. "all" has no start.
export const RANGE_MS: Readonly<Record<LogRange, number | null>> = {
  "1h": HOUR_MS,
  "24h": DAY_MS,
  "7d": 7 * DAY_MS,
  all: null,
}

// The filters of the page. `device` is the text of `?device=`, or `null` for
// any device. The page checks it with `isAddress` of
// features/query-log/address.ts before a read.
export type LogFilters = { range: LogRange; device: string | null }

// The search of the query log, for its route: `?range=` and `?device=`. A key
// that the address does not hold, a range that the page does not know and an
// empty device stay out, so the page applies its default.
export type LogSearch = { range?: LogRange; device?: string }

export function logSearch(search: Record<string, unknown>): LogSearch {
  const range = LOG_RANGES.find((each) => each === search.range)
  const device = typeof search.device === "string" && search.device !== "" ? search.device : undefined
  return { ...(range === undefined ? {} : { range }), ...(device === undefined ? {} : { device }) }
}

// The filters of the page. No range gives the last hour, and no device gives
// any device.
export function parseFilters({ range, device }: LogSearch): LogFilters {
  return { range: range ?? "1h", device: device ?? null }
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
// last hour and any device, stay out of the query string.
export function logHref({ range, device }: LogFilters) {
  const search: LogSearch = {}
  if (range !== "1h") search.range = range
  if (device !== null) search.device = device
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
