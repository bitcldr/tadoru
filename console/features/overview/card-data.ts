// The summary cards of the overview. This file gives numbers and keys of
// common.json, and the component formats them with lib/format.ts. The rules
// are in docs/02-monitor/02-overview.md.
import type { SourceReport } from "../../lib/api/blocklists.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Hour } from "../../lib/api/stats.ts"
import { formatHour, formatHourOfDate } from "../../lib/format.ts"
import type { Panel } from "../../lib/polling/panel.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"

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
