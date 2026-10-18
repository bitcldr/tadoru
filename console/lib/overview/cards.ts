// The five cards of the overview. This file gives numbers and keys of
// common.json, and the component formats them with lib/format.ts. The rules
// are in docs/02-monitor/02-overview.md.
import type { SourceReport } from "../api/blocklists.ts"
import type { Result } from "../api/client.ts"
import type { Problem } from "../api/problem.ts"
import type { Hour } from "../api/stats.ts"

// A count and its share of the queries, from 0 to 1. No queries give a
// share of 0.
export type ShareCard = { count: number; share: number }

// The card "Rules on lists". A server that keeps no lists answers 503, and
// the card then says "No blocklists".
export type RulesCard =
  | { kind: "ready"; rules: number }
  | { kind: "none"; key: "overview.cards.noLists" }
  | { kind: "failed"; problem: Problem }

// Percentiles of hours cannot be added into one percentile of the range. So
// the card gives the p95 of the newest hour, and the highest p95 of the range
// with the start of its hour. With no hours, it is null.
export type SlowestCard = { newest: number; worst: number; worstHour: number }

// The four cards that come from the hours. The card "Rules on lists" comes
// from its own read, so it has its own loading and error state: see
// rulesCard.
export type OverviewCards = {
  queries: number
  blocked: ShareCard
  cached: ShareCard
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
    blocked: { count: blocked, share: shareOf(blocked, queries) },
    cached: { count: cached, share: shareOf(cached, queries) },
    slowest: slowestCard(hours),
  }
}

// The card "Rules on lists", from the answer of GET /api/blocking/sources:
// the sum of the rules that each source serves. A source that serves nothing
// adds 0.
export function rulesCard(sources: Result<SourceReport[]>): RulesCard {
  if (!sources.ok) {
    return sources.problem.status === 503
      ? { kind: "none", key: "overview.cards.noLists" }
      : { kind: "failed", problem: sources.problem }
  }
  const rules = sources.data.reduce((sum, source) => sum + (source.serving?.rules ?? 0), 0)
  return { kind: "ready", rules }
}

function shareOf(part: number, whole: number): number {
  return whole === 0 ? 0 : part / whole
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
  return { newest: newest.p95_us, worst: worst.p95_us, worstHour: worst.hour }
}
