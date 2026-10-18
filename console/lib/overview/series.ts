// The points of the chart "Queries per hour, by answer". The server answers
// only the hours that have a bucket, so this file fills the holes with zeros.
// The rules are in docs/02-monitor/02-overview.md.
import type { Hour } from "../api/stats.ts"

const HOUR_MS = 3_600_000

// One bar of the chart. `hour` is the start of a UTC hour in epoch
// milliseconds, as the server keys its buckets.
export type SeriesPoint = { hour: number; cached: number; answered: number; blocked: number; failed: number }

// The four parts of one hour. The server counts them apart, but a cached
// failure can be in two of them. So `answered` is what is left of the queries,
// and never below 0.
export function partsOf(hour: Hour): Omit<SeriesPoint, "hour"> {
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
    points.push(hour ? { hour: at, ...partsOf(hour) } : { hour: at, cached: 0, answered: 0, blocked: 0, failed: 0 })
  }
  return points
}
