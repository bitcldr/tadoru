// The rows of the top lists of names and devices. The rules are in
// docs/02-monitor/02-overview.md.
import type { Rank } from "../api/stats.ts"

// The key of the row that sums everything past the limit of the server.
const OTHER = "other"

// `blockedShare` is the share of `queries` that a blocklist answered, from 0
// to 1. A row with no queries has a share of 0.
export type TopRow = { key: string; queries: number; blocked: number; blockedShare: number }

// The ranks come busiest first. This leaves out the `other` row and keeps the
// first `limit` rows.
export function topRows(ranks: readonly Rank[], limit: number): TopRow[] {
  return ranks
    .filter((rank) => rank.key !== OTHER)
    .slice(0, limit)
    .map(({ key, queries, blocked }) => ({
      key,
      queries,
      blocked,
      blockedShare: queries === 0 ? 0 : blocked / queries,
    }))
}

// The query log of one device. The query log reads `?device=` (docs/02-monitor/
// 03-query-log.md), and the colons of an IPv6 address are encoded.
export function deviceHref(address: string): string {
  return `/queries/?device=${encodeURIComponent(address)}`
}
