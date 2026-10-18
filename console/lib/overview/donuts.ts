// The parts of a donut and of its legend. A donut has at most 6 parts. The
// rules are in docs/02-monitor/02-overview.md.
import type { Hour } from "../api/stats.ts"
import { partsOf } from "./series.ts"

// `key` is a key of common.json. The component calls `t` with it.
export type DonutInput = { key: string; count: number }

// `percent` has one decimal, and the percents of one donut add up to 100.
export type DonutPart = DonutInput & { percent: number }

export const OTHER_KEY = "overview.donut.other"

// At most `max` parts, biggest first. With more parts than `max`, it keeps the
// top `max - 1` and folds the rest into one "Other" part. A part of 0 is left
// out first, so it never takes a place.
export function donutParts(parts: readonly DonutInput[], max: number): DonutPart[] {
  const sorted = parts.filter((part) => part.count > 0).toSorted((a, b) => b.count - a.count)
  let kept: DonutInput[] = sorted
  if (sorted.length > max) {
    const rest = sorted.slice(max - 1).reduce((sum, part) => sum + part.count, 0)
    kept = [...sorted.slice(0, max - 1), { key: OTHER_KEY, count: rest }]
  }
  const tenths = tenthsOf(kept.map((part) => part.count))
  return kept.map((part, index) => ({ ...part, percent: (tenths[index] ?? 0) / 10 }))
}

// The "How answered" donut: the four parts of the chart, summed over the
// range. The parts that wait for the server are not here.
export function answeredParts(hours: readonly Hour[]): DonutPart[] {
  const sums = { answered: 0, cached: 0, blocked: 0, failed: 0 }
  for (const hour of hours) {
    const parts = partsOf(hour)
    sums.answered += parts.answered
    sums.cached += parts.cached
    sums.blocked += parts.blocked
    sums.failed += parts.failed
  }
  return donutParts(
    [
      { key: "overview.series.answered", count: sums.answered },
      { key: "overview.series.cached", count: sums.cached },
      { key: "overview.series.blocked", count: sums.blocked },
      { key: "overview.series.failed", count: sums.failed },
    ],
    6,
  )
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
