// The statistics routes: the hourly buckets and the top lists. A query log
// that does not run answers 503. Tests give their own fetch as the last
// parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components } from "./schema.d.ts"

export type Hour = components["schemas"]["Hour"]
export type Rank = components["schemas"]["Rank"]

// A time range in milliseconds since the Unix epoch. Both ends are inside.
export type Range = { from: number; to: number }

// The console names the lists by what they hold. The server calls them
// `domains` and `clients`.
export type TopList = "names" | "devices"

const KINDS: Record<TopList, components["schemas"]["TopKind"]> = { names: "domains", devices: "clients" }

// GET /api/stats/hourly. It answers only the hours that have a bucket,
// oldest first.
export function readHourly({ from, to }: Range, signal?: AbortSignal, send?: typeof fetch): Promise<Result<Hour[]>> {
  return request<Hour[]>("GET", withQuery("/api/stats/hourly", { from, to }), { signal }, send)
}

// GET /api/stats/top. It answers the busiest first. The last row, with the
// key `other`, sums the rows past the limit.
export function readTop(
  { list, from, to, limit }: Range & { list: TopList; limit?: number },
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Rank[]>> {
  const path = withQuery("/api/stats/top", { kind: KINDS[list], from, to, limit })
  return request<Rank[]>("GET", path, { signal }, send)
}
