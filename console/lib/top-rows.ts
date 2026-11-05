// The rows of the top lists of names, devices and blocked names. The rules are in
// docs/02-monitor/02-overview.md.
import type { BlockedRank, Rank } from "./api/stats.ts"
import { logHref } from "./polling/log-filters.ts"
import type { OverviewRange } from "./polling/overview-range.ts"

// The key of the row that sums everything past the limit of the server.
const OTHER = "other"

export type TopRow = { key: string; queries: number; blocked: number }

// The ranks come busiest first, no more than the limit of the read. This
// leaves out the `other` row.
export function topRows(ranks: readonly Rank[]): TopRow[] {
  return ranks.filter((rank) => rank.key !== OTHER).map(({ key, queries, blocked }) => ({ key, queries, blocked }))
}

export type BlockedRow = { key: string; blocked: number }

// The blocked names come most blocked first, no more than the limit of the read. This leaves out
// the `other` row.
export function blockedRows(names: readonly BlockedRank[]): BlockedRow[] {
  return names.filter((rank) => rank.key !== OTHER).map(({ key, blocked }) => ({ key, blocked }))
}

// The query log of one device, over the range of the overview. The query
// log reads `?range=` and `?device=` (docs/02-monitor/03-query-log.md), and
// the colons of an IPv6 address are encoded.
export function deviceHref(address: string, range: OverviewRange) {
  return logHref({ range, device: address })
}
