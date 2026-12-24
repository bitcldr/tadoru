// The reads of the statistics of the overview, as queries of the cache.
// The key of a read that hangs on the range names the range, not its ends. Each read takes the ends from the clock when it starts,
// so each poll reads the same query, and a panel keeps its data while it reads. Tests give their
// own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import type { Problem } from "../../lib/api/problem.ts"
import {
  type Hour,
  type Latency,
  type Range,
  readHourly,
  readLatency,
  readTop,
  readTopBlocked,
  readUpstreams,
  type TopBlocked,
  type TopList,
  type TopRanks,
  type Upstreams,
} from "../../lib/api/stats.ts"
import { busyRetryMs } from "../../lib/busy-retry.ts"
import { type OverviewRange, rangeOf } from "../../lib/polling/overview-range.ts"

// The rows that a top list shows. The server sends no more than this.
const TOP_LIMIT = 10

// The hours of a read, with the ends of the range that the read asked for. The chart needs the
// ends to fill the hours that have no bucket.
export type HoursRead = Range & { hours: Hour[] }

// A top list, with the ends of the range that the read asked for. The note of how far back the
// list reaches counts only the hours of that range (`names-reach.ts`).
export type TopRead = Range & TopRanks

// The response times of a range, with the ends of the range that the read asked for.
export type LatencyRead = Range & Latency

// The top blocked names, with the ends of the range that the read asked for, as a top list.
export type TopBlockedRead = Range & TopBlocked

export function hourlyQuery(range: OverviewRange, send?: typeof fetch) {
  return {
    queryKey: keys.hourly(range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<HoursRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, hours: unwrap(await readHourly(span, signal, send)) }
    },
  }
}

// The response times of the whole range, with the ends of the range that the read asked for. The
// card names the hour where the times start only where it is later than the first hour of the
// range (`latencyCard`).
export function latencyQuery(range: OverviewRange, send?: typeof fetch) {
  return {
    queryKey: keys.latency(range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<LatencyRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, ...unwrap(await readLatency(span, signal, send)) }
    },
  }
}

export function topQuery(list: TopList, range: OverviewRange, send?: typeof fetch) {
  return {
    queryKey: keys.top(list, range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<TopRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, ...unwrap(await readTop({ list, ...span, limit: TOP_LIMIT }, signal, send)) }
    },
  }
}

// The top blocked names.
export function topBlockedQuery(range: OverviewRange, send?: typeof fetch) {
  return {
    queryKey: keys.topBlocked(range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<TopBlockedRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, ...unwrap(await readTopBlocked({ ...span, limit: TOP_LIMIT }, signal, send)) }
    },
  }
}

// How each upstream did in the last hour, which no range changes. The server lets one read run at a
// time, so another open page can give this one a 429. It then reads once more after a second.
export function upstreamsQuery(send?: typeof fetch) {
  return {
    queryKey: keys.upstreams,
    queryFn: async ({ signal }: QueryFunctionContext): Promise<Upstreams> => unwrap(await readUpstreams(signal, send)),
    retry: (failures: number, problem: Problem) => busyRetryMs(problem, failures) !== null,
    retryDelay: (failures: number, problem: Problem) => busyRetryMs(problem, failures) ?? 0,
  }
}
