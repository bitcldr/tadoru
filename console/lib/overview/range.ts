// The time range of the overview, from `?range=`. Each `hour` of the server
// is the start of a UTC hour in epoch milliseconds, so `from` is floored in
// epoch milliseconds too. The local `startOfHour` of date-fns is not used:
// in a zone such as UTC+5:30, it misses every bucket.
import type { Range } from "../api/stats.ts"

export type OverviewRange = "24h" | "7d" | "30d"

export const OVERVIEW_RANGES: readonly OverviewRange[] = ["24h", "7d", "30d"]

const HOUR_MS = 3_600_000

// The hours before the current hour that each range holds. With the current
// hour, the ranges hold 24, 168 and 720 hours.
const HOURS_BACK: Readonly<Record<OverviewRange, number>> = { "24h": 23, "7d": 167, "30d": 719 }

// The value of `?range=`. Another value, or none, gives 24h.
export function parseRange(text: string | null | undefined): OverviewRange {
  return OVERVIEW_RANGES.find((range) => range === text) ?? "24h"
}

// `now` is the clock of the browser in epoch milliseconds, and is the end of
// the range.
export function rangeOf(range: OverviewRange, now: number): Range {
  const hourStart = Math.floor(now / HOUR_MS) * HOUR_MS
  return { from: hourStart - HOURS_BACK[range] * HOUR_MS, to: now }
}
