// The summary cards of the overview. This file gives numbers and keys of
// common.json, and the component formats them with lib/format.ts. A band of
// time has its own format here, `bandParts`. The rules are in
// docs/02-monitor/02-overview.md.
import type { SourceReport } from "../../lib/api/blocklists.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { ProbeState } from "../../lib/api/capabilities.ts"
import type { Hour, LatencyBand } from "../../lib/api/stats.ts"
import { formatHour, formatHourOfDate } from "../../lib/format.ts"
import type { Panel } from "../../lib/polling/panel.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"
import type { LatencyRead } from "./reads.ts"

// Percentiles of hours cannot be added into one percentile of the range. So
// the card gives p50, p95 and p99 of the newest hour with its start, and
// the highest p95 of the range with the start of its hour. Percentiles of the
// whole range wait for the server (decision 150). The newest hour is
// the newest that the server sent, which can be hours or days before now,
// because an hour with no queries has no bucket. With no hours, it is null.
export type SlowestCard = {
  p50: number
  newest: number
  p99: number
  newestHour: number
  worst: number
  worstHour: number
  // How many hours the range has with queries.
  hours: number
}

// The figures that come from the hours. The card "Rules on lists" comes
// from its own read, so it has its own loading and error state: see
// rulesCard. The component gives the shares of the queries with formatShare.
export type OverviewCards = {
  queries: number
  blocked: number
  cached: number
  slowest: SlowestCard | null
}

// `hours` is the answer of GET /api/stats/hourly, oldest first.
export function overviewCards(hours: readonly Hour[]): OverviewCards {
  let queries = 0
  let blocked = 0
  let cached = 0
  for (const hour of hours) {
    queries += hour.queries
    blocked += hour.blocked
    cached += hour.cached
  }
  return {
    queries,
    blocked,
    cached,
    slowest: slowestCard(hours),
  }
}

// The card "Rules on lists", from the answer of GET /api/blocking/sources:
// the sum of the rules that each source serves. A source that serves nothing
// adds 0. A server that keeps no lists answers 503, and gives "none": the
// card then says "No blocklists". It is not null, because a panel with null
// data has no read yet. The server names no problem type for that 503,
// so the status alone decides. `data` and `error` are those of the query,
// which keeps the last answer after a failed read.
export function rulesCard({ data, error }: { data?: SourceReport[]; error: Problem | null }): Panel<number | "none"> {
  if (error?.status === 503) return { data: "none", problem: null }
  const rules = data?.reduce((sum, source) => sum + (source.serving?.rules ?? 0), 0)
  return { data: rules ?? null, problem: error }
}

// The hours come oldest first, so the oldest of two equal worst hours wins.
function slowestCard(hours: readonly Hour[]): SlowestCard | null {
  const [first] = hours
  const newest = hours.at(-1)
  if (!first || !newest) return null
  let worst = first
  for (const hour of hours) {
    if (hour.p95_us > worst.p95_us) worst = hour
  }
  return {
    p50: newest.p50_us,
    newest: newest.p95_us,
    p99: newest.p99_us,
    newestHour: newest.hour,
    worst: worst.p95_us,
    worstHour: worst.hour,
    hours: hours.length,
  }
}

// The start of an hour, such as the newest or the worst one, in the zone of
// the browser. A range of 24 hours gives the time of day. A longer range has
// more than one day, so it gives the date too.
export function hourTime(hour: number, range: OverviewRange): string {
  return range === "24h" ? formatHour(hour) : formatHourOfDate(hour)
}

// The line under the figures of the slowest card. "other" names the slowest
// hour of the range, and "latest" says that the newest hour is the slowest,
// so the card names that hour and its p95 once. A range of one hour has
// nothing to compare, so it has no line.
export type SlowestLine = { kind: "other"; time: string } | { kind: "latest" }

// The times that the two lines of the slowest card name. The figures are of
// the newest hour, so the line above them names the newest hour. Of two equal
// hours, the oldest is the slowest, so a newest hour that only ties an older
// one leaves the older one in the line.
export function slowestTimes(slowest: SlowestCard, range: OverviewRange): { newest: string; line: SlowestLine | null } {
  const newest = hourTime(slowest.newestHour, range)
  if (slowest.hours === 1) return { newest, line: null }
  if (slowest.worstHour === slowest.newestHour) return { newest, line: { kind: "latest" } }
  return { newest, line: { kind: "other", time: hourTime(slowest.worstHour, range) } }
}

// The card "Response time", from the answer of GET /api/stats/latency: p50, p95 and p99 of the
// whole range (decisions 150 and 179 of the maintainer, ADR-063). "empty" is a range with no
// queries, and "none" a range whose hours keep no times, such as hours that an older build
// counted. "waiting" is a server without the route.
//
// `note` says that the server left hours out, where `answers` is less than `queries`. "since"
// names the hour where the times start, where it is later than the first hour of the range
// (decision 161). Else the hours left out come later, such as an hour of a damaged file, and
// "some" names no hour. A later `since` with every question counted is a quiet first hour, so it
// gives no note. Every range ends now, so an hour is nearly always still being counted, and
// `counting` gives no note.
export type LatencyNote = { kind: "since"; hour: number } | { kind: "some" }

export type LatencyCard =
  | { kind: "waiting" }
  | { kind: "empty" }
  | { kind: "none" }
  | { kind: "figures"; p50: LatencyBand; p95: LatencyBand; p99: LatencyBand; note: LatencyNote | null }

export function latencyCard({ from, answers, queries, since, p50, p95, p99 }: LatencyRead): LatencyCard {
  if (queries === 0) return { kind: "empty" }
  if (answers === 0 || !p50 || !p95 || !p99) return { kind: "none" }
  return { kind: "figures", p50, p95, p99, note: latencyNote(from, answers, queries, since) }
}

function latencyNote(from: number, answers: number, queries: number, since?: number | null): LatencyNote | null {
  if (answers >= queries) return null
  return since !== undefined && since !== null && since > from ? { kind: "since", hour: since } : { kind: "some" }
}

// The panel of the card. A server without the route answers 404, so the page reads the times only
// where the OpenAPI document has the route, and the card waits for it in its place (ADR-013).
// While the document loads, the card loads. `panel` is that of the query, which keeps the last
// answer after a failed read.
export function latencyPanel(view: "loading" | ProbeState, panel: Panel<LatencyRead>): Panel<LatencyCard> {
  if (view === "waiting") return { data: { kind: "waiting" }, problem: null }
  if (view === "loading") return { data: null, problem: null }
  return { data: panel.data && latencyCard(panel.data), problem: panel.problem }
}

// A band as a figure of the card: the number and the unit apart, so the card draws the unit
// smaller. The time is under the upper edge of its band, so the figure is that edge after "<",
// rounded up so that the sign stays true: "<1.4 ms" for 1.33 ms. The last band, 10 s and more,
// has no upper edge, so it gives its lower edge after "≥", rounded down.
export function bandParts(band: LatencyBand, lang: string): { value: string; unit: "ms" | "s" } {
  if (band.to_us === undefined || band.to_us === null) {
    const { value, unit } = edgeParts(band.from_us, lang, Math.floor)
    return { value: `≥${value}`, unit }
  }
  const { value, unit } = edgeParts(band.to_us, lang, Math.ceil)
  return { value: `<${value}`, unit }
}

// An edge in microseconds, in four signs at most, so the three figures of the card fit their
// columns at 1280 px and at 360 px: one decimal under 10 ms, whole milliseconds up to 1 s, then
// seconds with one decimal, and whole seconds from 10 s. So "<0.5 ms", "<4.3 ms", "<43 ms",
// "<1.4 s" and "≥10 s". `round` rounds to the shown digits, up or down.
function edgeParts(us: number, lang: string, round: (value: number) => number): { value: string; unit: "ms" | "s" } {
  const digits = (fraction: number) =>
    new Intl.NumberFormat(lang, { minimumFractionDigits: fraction, maximumFractionDigits: fraction })
  if (us < 10_000) return { value: digits(1).format(round(us / 100) / 10), unit: "ms" }
  const ms = round(us / 1_000)
  if (ms < 1_000) return { value: digits(0).format(ms), unit: "ms" }
  const tenths = round(us / 100_000)
  if (tenths < 100) return { value: digits(1).format(tenths / 10), unit: "s" }
  return { value: digits(0).format(round(us / 1_000_000)), unit: "s" }
}
