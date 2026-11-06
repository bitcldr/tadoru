// The points of the chart "Queries per hour, by answer". The server answers
// only the hours that have a bucket, so this file fills the holes with zeros.
// The rules are in docs/02-monitor/02-overview.md.
import type { Hour } from "../../lib/api/stats.ts"
import { formatDay, formatHour } from "../../lib/format.ts"
import { HOUR_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"
import { hourTime } from "./card-data.ts"

// The four parts of a bar.
export type SeriesKey = "cached" | "answered" | "blocked" | "failed"

// One bar of the chart. `hour` is the start of a UTC hour in epoch
// milliseconds, as the server keys its buckets. `queries` is the count of the
// server, which the tip of the bar gives, as the cards do.
export type SeriesPoint = { hour: number; queries: number } & Record<SeriesKey, number>

// The four parts of one hour. The server counts them apart, but a cached
// failure can be in two of them. So `answered` is what is left of the queries,
// and never below 0.
export function partsOf(hour: Hour): Record<SeriesKey, number> {
  const { queries, cached, blocked, failed } = hour
  return { cached, answered: Math.max(0, queries - cached - blocked - failed), blocked, failed }
}

// One point per hour, in steps of one hour from `from`, up to and with `to`.
// `from` is a whole UTC hour, as `rangeOf` gives it. An hour without a bucket
// gives zeros, so the time axis has no holes.
export function hourlySeries(hours: readonly Hour[], from: number, to: number): SeriesPoint[] {
  const byHour = new Map(hours.map((hour) => [hour.hour, hour]))
  const points: SeriesPoint[] = []
  for (let at = from; at <= to; at += HOUR_MS) {
    const hour = byHour.get(at)
    points.push(
      hour
        ? { hour: at, queries: hour.queries, ...partsOf(hour) }
        : { hour: at, queries: 0, cached: 0, answered: 0, blocked: 0, failed: 0 },
    )
  }
  return points
}

// The oldest hour that the chart draws, from `from` up to and with `to`, whose counts can be a
// few minutes behind the query log: the server gave only what its last fold counted (`behind`).
// Null where no such hour is in the range. The chart then names it in a note (decision 212 of
// the maintainer).
export function behindFrom(hours: readonly Hour[], from: number, to: number): number | null {
  let oldest: number | null = null
  for (const hour of hours) {
    if (hour.behind && hour.hour >= from && hour.hour <= to && (oldest === null || hour.hour < oldest)) {
      oldest = hour.hour
    }
  }
  return oldest
}

// The note of the chart where its counts can be behind the query log. "from" names the oldest hour
// of the chart that is behind. The hourly read leaves out an hour with no bucket before its first
// fold, so the latency read can be behind where no hour of the chart is. Then "newest" names no
// hour. The two reads poll at different moments, so for a few seconds one can say behind and the
// other not.
export type ChartBehind = { kind: "from"; hour: number } | { kind: "newest" }

export function chartBehind(
  hours: readonly Hour[],
  from: number,
  to: number,
  latencyBehind: boolean,
): ChartBehind | null {
  const hour = behindFrom(hours, from, to)
  if (hour !== null) return { kind: "from", hour }
  return latencyBehind ? { kind: "newest" } : null
}

// The parts of a bar, from the bottom up, with the key of their words, of
// the line that says what the part means, and their color. The colors are
// tokens of app/globals.css (ADR-018): two steps of gray for the normal mass,
// and two steps of crimson for blocked and failed. `color` fills the chart.
// `swatch` is the class of the same color, for the legend and the tip.
// Tailwind finds a class name only when it is written in full.
export type Series = { key: SeriesKey; label: string; meaning: string; color: string; swatch: string }

export const SERIES: readonly Series[] = [
  {
    key: "cached",
    label: "overview.series.cached",
    meaning: "overview.meaning.cached",
    color: "var(--series-cached)",
    swatch: "bg-series-cached",
  },
  {
    key: "answered",
    label: "overview.series.answered",
    meaning: "overview.meaning.answered",
    color: "var(--series-answered)",
    swatch: "bg-series-answered",
  },
  {
    key: "blocked",
    label: "overview.series.blocked",
    meaning: "overview.meaning.blocked",
    color: "var(--series-blocked)",
    swatch: "bg-series-blocked",
  },
  {
    key: "failed",
    label: "overview.series.failed",
    meaning: "overview.meaning.failed",
    color: "var(--series-failed)",
    swatch: "bg-series-failed",
  },
]

// Whether one hour of the series has a query. A range without one shows a
// line of words, and no empty chart.
export function hasQueries(points: readonly SeriesPoint[]): boolean {
  return points.some((point) => SERIES.some(({ key }) => point[key] > 0))
}

// The counts that the line for a screen reader names, each with the key of its words.
const PEAKS = {
  queries: "overview.chart.summary",
  blocked: "overview.chart.blockedSummary",
  failed: "overview.chart.failedSummary",
} as const

// The summary of the chart for a screen reader: the hour with the most queries, and the hours with
// the most blocked and the most failed queries, each the oldest of a tie. A count that no hour has
// gives no line.
export function queriesSummary(points: readonly SeriesPoint[], range: OverviewRange): Phrase[] {
  return (Object.keys(PEAKS) as (keyof typeof PEAKS)[]).flatMap((count) => {
    let peak: SeriesPoint | undefined
    for (const point of points) {
      if (point[count] > (peak?.[count] ?? 0)) peak = point
    }
    return peak ? [{ key: PEAKS[count], values: { [count]: peak[count], time: hourTime(peak.hour, range) } }] : []
  })
}

// The hours that the time axis names, in the zone of the browser. The chart of
// queries and the chart of devices share it. A range of 24 hours names every
// third hour. A longer range names the first hour of each day. The points are
// UTC hours, so in a zone such as UTC+5:30 a day starts at 00:30.
export function axisTicks(points: readonly { hour: number }[], range: OverviewRange): number[] {
  const marks =
    range === "24h"
      ? (at: number) => new Date(at).getHours() % 3 === 0
      : (at: number) => new Date(at).getDate() !== new Date(at - HOUR_MS).getDate()
  return points.map((point) => point.hour).filter(marks)
}

// The width of the axis of counts of both charts, in pixels. With one width, the hours of the two
// charts line up. It holds a count such as "1,200,000" at the size of the ticks.
export const Y_AXIS_WIDTH = 60

// The props of the time axis of a chart of hours: the hours of `axisTicks`, each named by its
// hour in the range of 24 hours and by its day in a longer range, in the gray of the page. The
// chart of queries and the chart of devices share it, so their hours line up.
export function timeAxis(points: readonly { hour: number }[], range: OverviewRange, lang: string) {
  return {
    dataKey: "hour",
    ticks: axisTicks(points, range),
    tickFormatter: range === "24h" ? formatHour : (at: number) => formatDay(at, lang),
    tick: { fill: "var(--muted-foreground)", fontSize: 12 },
    tickLine: false,
    axisLine: { stroke: "var(--border)" },
    interval: "preserveStartEnd" as const,
    minTickGap: 16,
  }
}
