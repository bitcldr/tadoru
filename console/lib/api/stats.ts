// The statistics routes: the hourly buckets, the response times of a range, the top lists, the top
// blocked names and the upstreams of the last hour. A query log that does not run answers 503, except
// on the route of the upstreams, which counts in memory. Tests give their own fetch as the last
// parameter.
import { call, type Result } from "./client.ts"
import { hourly, latency, top, topBlocked, upstreams } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"

export type Hour = Gen.Hour
// The questions of one hour by the transport that they came over.
export type HourTransports = Gen.HourTransports
export type Rank = Gen.Rank
// The response times of a range: the band of time of p50, p95 and p99, with `answers`, the answers
// that the bands count, `queries`, the questions of the range, `since`, the oldest hour that keeps
// bands, `counting`, whether an hour of the range is still being counted, and `behind`, whether
// such an hour gives only what the last fold counted, which can be minutes behind its rows.
export type Latency = Gen.Latency
// One band of time: the answers that took at least `from_us` and less than `to_us`. The last band,
// 10 s and more, has no `to_us`.
export type LatencyBand = Gen.LatencyBand
// A top list as the server answers it: the ranks, `names_since`, the start of the oldest hour of
// the range whose list names a key, and `names_missing`, whether a later hour with questions names
// no key. The overview gives its notes from both where names were lost.
export type TopRanks = Gen.TopList
// The names with the most blocked questions: the names, `names_since` and `names_missing` of the
// blocked names, and `exact`, whether every hour of the range holds its whole list of blocked
// names.
export type TopBlocked = Gen.TopBlocked
export type BlockedRank = Gen.BlockedRank
// How the rows behind a list, a count of devices or a percentile were kept, under `keep_one_row_in`:
// `all`, `one_in` with `one_in` as N, `mixed`, or `counts_alone`, where no row holds the questions.
export type Kept = Gen.Kept
// How each upstream did in the last hour: a row for each upstream in the order of the settings, and
// `walk`, all the name servers that a server that recurses asked, added up.
export type Upstreams = Gen.Upstreams
export type UpstreamRow = Gen.UpstreamRow
// The attempts of a row by their end, the band of time of p50 and p95, and `since`, where the
// counts start.
export type Attempts = Gen.Attempts

// A time range in milliseconds since the Unix epoch. Both ends are inside.
export type Range = { from: number; to: number }

// The console names the lists by what they hold. The server calls them
// `domains` and `clients`.
export type TopList = "names" | "devices"

const KINDS: Record<TopList, Gen.TopKind> = { names: "domains", devices: "clients" }

// GET /api/stats/hourly. It answers only the hours that have counts, oldest
// first. The server counts the current hour, and the hour before it until
// its fold, from the rows of the query log, and marks them with `counting`.
// A very busy hour, or an hour a short time after a restart, gives only what
// the last fold counted. `behind` marks it, and its counts can be minutes
// behind its rows. `behind` is never true without `counting`.
export function readHourly({ from, to }: Range, signal?: AbortSignal, send?: typeof fetch): Promise<Result<Hour[]>> {
  return call(hourly({ query: { from, to }, signal, fetch: send }))
}

// GET /api/stats/latency. The bands of the hours add up, so its percentiles are of the whole range,
// unlike the percentiles of each hour in GET /api/stats/hourly.
export function readLatency({ from, to }: Range, signal?: AbortSignal, send?: typeof fetch): Promise<Result<Latency>> {
  return call(latency({ query: { from, to }, signal, fetch: send }))
}

// GET /api/stats/top. Its `ranks` come busiest first. The last row, with the
// key `other`, sums the rows past the limit. A server of contract 2 answers
// the list alone, which gives a problem of the console, not a crash of a
// caller that reads `ranks`.
export async function readTop(
  { list, from, to, limit }: Range & { list: TopList; limit?: number },
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<TopRanks>> {
  const answer = await call(top({ query: { kind: KINDS[list], from, to, limit }, signal, fetch: send }))
  if (!answer.ok) return answer
  const { ranks } = (answer.data ?? {}) as { ranks?: unknown }
  if (!Array.isArray(ranks)) {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer holds no ranks") }
  }
  return answer
}

// GET /api/stats/top-blocked. Its `names` come most blocked first. The last row, with the key
// `other`, sums the blocked questions past the limit. A body without `names` gives a problem of
// the console, not a crash of a caller that reads them.
export async function readTopBlocked(
  { from, to, limit }: Range & { limit?: number },
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<TopBlocked>> {
  const answer = await call(topBlocked({ query: { from, to, limit }, signal, fetch: send }))
  if (!answer.ok) return answer
  const { names } = (answer.data ?? {}) as { names?: unknown }
  if (!Array.isArray(names)) {
    return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer holds no names") }
  }
  return answer
}

// GET /api/stats/upstreams. It takes no range: the server counts the last hour in memory, and a
// start empties the counts. It lets one read run at a time, and answers a second one with a 429.
export function readUpstreams(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Upstreams>> {
  return call(upstreams({ signal, fetch: send }))
}
