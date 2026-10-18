// The parts of a donut and of its legend. The rules are in
// docs/02-monitor/02-overview.md.
import type { Hour } from "../api/stats.ts"
import { partsOf, type SeriesKey } from "./series.ts"

export type DonutInput<Key extends string = string> = { key: Key; count: number }

// `percent` has one decimal, and the percents of one donut add up to 100.
export type DonutPart<Key extends string = string> = DonutInput<Key> & { percent: number }

// Every part, biggest first. A part of 0 is left out. The one donut of today
// has four parts. A donut that can have more than 6 parts will fold the rest
// into one "Other" part, and that rule comes with it.
export function donutParts<Key extends string>(parts: readonly DonutInput<Key>[]): DonutPart<Key>[] {
  const kept = parts.filter((part) => part.count > 0).toSorted((a, b) => b.count - a.count)
  const tenths = tenthsOf(kept.map((part) => part.count))
  return kept.map((part, index) => ({ ...part, percent: (tenths[index] ?? 0) / 10 }))
}

// The "How answered" donut: the four parts of the chart, summed over the
// range. Each part is keyed by its part of the chart, so it takes its words
// and its color from SERIES. The parts that wait for the server are not here.
export function answeredParts(hours: readonly Hour[]): DonutPart<SeriesKey>[] {
  const sums: Record<SeriesKey, number> = { answered: 0, cached: 0, blocked: 0, failed: 0 }
  for (const hour of hours) {
    const parts = partsOf(hour)
    sums.answered += parts.answered
    sums.cached += parts.cached
    sums.blocked += parts.blocked
    sums.failed += parts.failed
  }
  return donutParts((["answered", "cached", "blocked", "failed"] as const).map((key) => ({ key, count: sums[key] })))
}

// Each count as tenths of a percent, so that they add up to exactly 1,000.
// Each one is first rounded down. The tenths that are left go to the counts
// with the biggest remainders, the first count winning a tie.
function tenthsOf(counts: readonly number[]): number[] {
  const total = counts.reduce((sum, count) => sum + count, 0)
  if (total === 0) return counts.map(() => 0)
  const exact = counts.map((count) => (count * 1000) / total)
  const tenths = exact.map(Math.floor)
  let left = 1000 - tenths.reduce((sum, tenth) => sum + tenth, 0)
  const order = exact
    .map((value, index) => ({ index, remainder: value - Math.floor(value) }))
    .toSorted((a, b) => b.remainder - a.remainder)
  for (const { index } of order) {
    if (left === 0) break
    tenths[index] = (tenths[index] ?? 0) + 1
    left -= 1
  }
  return tenths
}
