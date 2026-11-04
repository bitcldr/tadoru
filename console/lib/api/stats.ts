// The statistics routes: the hourly buckets and the top lists. A query log
// that does not run answers 503. Tests give their own fetch as the last
// parameter.
import { call, type Result } from "./client.ts"
import { hourly, top } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Hour = Gen.Hour
export type Rank = Gen.Rank

// A time range in milliseconds since the Unix epoch. Both ends are inside.
export type Range = { from: number; to: number }

// The console names the lists by what they hold. The server calls them
// `domains` and `clients`.
export type TopList = "names" | "devices"

const KINDS: Record<TopList, Gen.TopKind> = { names: "domains", devices: "clients" }

// GET /api/stats/hourly. It answers only the hours that have counts, oldest
// first. The server counts the current hour, and the hour before it until
// its fold, from the rows of the query log, and marks them with `counting`.
export function readHourly({ from, to }: Range, signal?: AbortSignal, send?: typeof fetch): Promise<Result<Hour[]>> {
  return call(hourly({ query: { from, to }, signal, fetch: send }))
}

// GET /api/stats/top. It answers the busiest first. The last row, with the
// key `other`, sums the rows past the limit.
export function readTop(
  { list, from, to, limit }: Range & { list: TopList; limit?: number },
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Rank[]>> {
  return call(top({ query: { kind: KINDS[list], from, to, limit }, signal, fetch: send }))
}
