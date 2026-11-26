// The points of the chart "Active devices per hour". The server answers only
// the hours that have a bucket, so this file fills the holes.
import type { Hour } from "../../lib/api/stats.ts"
import { HOUR_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"
import { hourTime } from "./card-data.ts"
import { isSampledHour } from "./sample-notes.ts"

// One bar of the chart. `devices` is the count of distinct devices of the hour, or null where the
// hour had questions and the server gave no count. Such an hour has no bar, a band of its own and
// the tip "Not counted", so it looks different from an hour with no device.
// `sampled` is true where the count rests on kept rows alone, so it can be lower than the truth.
export type DevicePoint = { hour: number; devices: number | null; sampled: boolean }

// A run of hours that were not counted, from the start of its first hour to the start of its last.
export type HourSpan = { from: number; to: number }

// One point per hour, in steps of one hour from `from`, up to and with `to`. An hour without a
// bucket, or with no question, had no device that asked, so it gives 0. An hour with questions and
// no `devices` gives null: an older release counted it, `store_clients` was off, or no question
// named a client.
export function deviceSeries(hours: readonly Hour[], from: number, to: number): DevicePoint[] {
  const byHour = new Map(hours.map((hour) => [hour.hour, hour]))
  const points: DevicePoint[] = []
  for (let at = from; at <= to; at += HOUR_MS) {
    const hour = byHour.get(at)
    const queries = hour?.queries ?? 0
    const devices = queries === 0 ? 0 : (hour?.devices ?? null)
    points.push({ hour: at, devices, sampled: queries > 0 && isSampledHour(hour?.kept, devices) })
  }
  return points
}

// The gray line under the chart, where an hour with questions has no count of devices.
export function devicesNote(points: readonly DevicePoint[]): Phrase | null {
  return points.some((point) => point.devices === null) ? { key: "overview.devicesNote", values: {} } : null
}

// The gray line under the chart, where the count of an hour rests on kept rows alone.
export function devicesSampleNote(points: readonly DevicePoint[]): Phrase | null {
  return points.some((point) => point.sampled) ? { key: "overview.sample.devices", values: {} } : null
}

// The line in place of the chart, where no hour has a count above 0 to draw: "No queries in this
// range", or the note where hours with questions have no count. Null where the chart draws.
export function devicesEmpty(points: readonly DevicePoint[]): Phrase | null {
  if (points.some((point) => (point.devices ?? 0) > 0)) return null
  return devicesNote(points) ?? { key: "overview.noQueries", values: {} }
}

// Each run of hours that were not counted, oldest first. The chart marks each one with a band.
export function uncountedSpans(points: readonly DevicePoint[]): HourSpan[] {
  const spans: HourSpan[] = []
  let last: number | null = null
  for (const point of points) {
    if (point.devices !== null) continue
    const span = spans.at(-1)
    if (span && last !== null && point.hour === last + HOUR_MS) span.to = point.hour
    else spans.push({ from: point.hour, to: point.hour })
    last = point.hour
  }
  return spans
}

// The point of the hour that the tooltip of Recharts names in its label. The tip takes its point
// from here, because Recharts can leave out the entry of an hour whose count is null.
export function pointAt(points: readonly DevicePoint[], label: unknown): DevicePoint | undefined {
  if (label === undefined || label === null || label === "") return undefined
  const hour = Number(label)
  return points.find((point) => point.hour === hour)
}

// The summary of the chart for a screen reader: the busiest hour, the oldest of a tie, and the
// count of hours that were not counted.
export function devicesSummary(points: readonly DevicePoint[], range: OverviewRange): Phrase[] {
  let busiest: DevicePoint | undefined
  for (const point of points) {
    if ((point.devices ?? 0) > (busiest?.devices ?? 0)) busiest = point
  }
  const summary: Phrase[] = []
  if (busiest) {
    summary.push({
      key: "overview.devicesSummary",
      values: { devices: busiest.devices ?? 0, time: hourTime(busiest.hour, range) },
    })
  }
  const uncounted = points.filter((point) => point.devices === null).length
  if (uncounted > 0) summary.push({ key: "overview.devicesUncounted", values: { count: uncounted } })
  return summary
}
