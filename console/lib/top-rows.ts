// The rows of the top lists of names and devices. The rules are in
// docs/02-monitor/02-overview.md.
import type { Rank } from "./api/stats.ts"
import { type LogRange, logHref } from "./polling/log-filters.ts"
import type { OverviewRange } from "./polling/overview-range.ts"

// The key of the row that sums everything past the limit of the server.
const OTHER = "other"

export type TopRow = { key: string; queries: number; blocked: number }

// The ranks come busiest first, no more than the limit of the read. This
// leaves out the `other` row.
export function topRows(ranks: readonly Rank[]): TopRow[] {
  return ranks.filter((rank) => rank.key !== OTHER).map(({ key, queries, blocked }) => ({ key, queries, blocked }))
}

// The range of the query log that holds the range of the overview. The query
// log has no range of 30 days, so 30 days opens all the rows.
const LOG_RANGE: Readonly<Record<OverviewRange, LogRange>> = { "24h": "24h", "7d": "7d", "30d": "all" }

// The query log of one device, over the range of the overview. The query
// log reads `?range=` and `?device=` (docs/02-monitor/03-query-log.md), and
// the colons of an IPv6 address are encoded.
export function deviceHref(address: string, range: OverviewRange) {
  return logHref({ range: LOG_RANGE[range], device: address })
}
