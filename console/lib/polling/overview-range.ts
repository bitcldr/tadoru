// The time range of the overview, from `?range=`. `from` is the start of a
// UTC hour, as the server keys its buckets (../hours.ts).
import type { Range } from "../api/stats.ts"
import { floorToUtcHour, HOUR_MS } from "../hours.ts"

export type OverviewRange = "24h" | "7d" | "30d"

export const OVERVIEW_RANGES: readonly OverviewRange[] = ["24h", "7d", "30d"]

// The hours before the current hour that each range holds. With the current
// hour, the ranges hold 24, 168 and 720 hours.
const HOURS_BACK: Readonly<Record<OverviewRange, number>> = { "24h": 23, "7d": 167, "30d": 719 }

// The value of `?range=`. Another value, or none, gives 24h.
export function parseRange(text: string | null | undefined): OverviewRange {
  return OVERVIEW_RANGES.find((range) => range === text) ?? "24h"
}

// The search of the overview, for its route. A range that the page does not
// know stays out, so the page shows the last 24 hours.
export function overviewSearch(search: Record<string, unknown>): { range?: OverviewRange } {
  const range = OVERVIEW_RANGES.find((each) => each === search.range)
  return range === undefined ? {} : { range }
}

// The link target of the overview with a range. The default, 24 hours, stays
// out of the query string.
export function overviewHref(range: OverviewRange) {
  return { to: "/", search: range === "24h" ? {} : { range } } as const
}

// `now` is the clock of the browser in epoch milliseconds, and is the end of
// the range.
export function rangeOf(range: OverviewRange, now: number): Range {
  return { from: floorToUtcHour(now) - HOURS_BACK[range] * HOUR_MS, to: now }
}
