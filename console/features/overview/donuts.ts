// The parts of a donut and of its legend. The rules are in
// docs/02-monitor/02-overview.md.
import type { Hour } from "../../lib/api/stats.ts"
import { formatCount, formatShare } from "../../lib/format.ts"
import { partsOf, SERIES, type Series, type SeriesKey } from "./series.ts"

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

// A donut: its parts, and the number in its hole.
export type Donut<Key extends string = string> = { parts: DonutPart<Key>[]; total: number }

// The "How answered" donut: the parts of the chart, summed over the range.
// Each part is keyed by its part of the chart, so it takes its words and its
// color from SERIES. The parts that wait for the server are not here.
//
// The hole gives the queries of the server, as the card "Queries" does. The
// percents are shares of the sum of the parts, which can be more: the server
// can count one query in two parts, such as a cached failure, and the
// Answered of an hour never goes below 0 (`partsOf`).
export function answeredDonut(hours: readonly Hour[]): Donut<SeriesKey> {
  const counts = SERIES.map(({ key }) => ({ key, count: 0 }))
  let total = 0
  for (const hour of hours) {
    const parts = partsOf(hour)
    for (const part of counts) part.count += parts[part.key]
    total += hour.queries
  }
  return { parts: donutParts(counts), total }
}

// What one part shows in its row of the legend and in its tip. `label` and
// `meaning` are keys of common.json. `count` and `share` are the number and
// the percent, in the forms of the language, such as "48,210" and "18.0%".
// A part too small for one tenth of a percent shows "<0.1%", so a part that
// is there never reads as "0.0%".
export type PartDetail = Pick<Series, "key" | "label" | "meaning" | "swatch"> & { count: string; share: string }

// SERIES has one entry for each key of SeriesKey.
const LOOK = Object.fromEntries(SERIES.map((series) => [series.key, series])) as Record<SeriesKey, Series>

export function partDetail(part: DonutPart<SeriesKey>, lang: string): PartDetail {
  const { key, label, meaning, swatch } = LOOK[part.key]
  const share =
    part.count > 0 && part.percent === 0 ? `<${formatShare(0.1, 100, lang)}` : formatShare(part.percent, 100, lang)
  return { key, label, meaning, swatch, count: formatCount(part.count, lang), share }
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
