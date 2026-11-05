// The reads of the overview that hang on its range, as queries of the cache (07-server-state.md).
// The key names the range, not its ends. Each read takes the ends from the clock when it starts,
// so each poll reads the same query, and a panel keeps its data while it reads. Tests give their
// own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import {
  type Hour,
  type Latency,
  type Range,
  readHourly,
  readLatency,
  readTop,
  readTopBlocked,
  type TopBlocked,
  type TopList,
  type TopRanks,
} from "../../lib/api/stats.ts"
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
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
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
// range (`latencyCard`). The page reads them only where the server has the route (`panelReady` of
// `waiting.ts`).
export function latencyQuery(range: OverviewRange, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.latency(range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<LatencyRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, ...unwrap(await readLatency(span, signal, send)) }
    },
  }
}

export function topQuery(list: TopList, range: OverviewRange, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.top(list, range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<TopRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, ...unwrap(await readTop({ list, ...span, limit: TOP_LIMIT }, signal, send)) }
    },
  }
}

// The top blocked names. The page reads them only where the server has the route
// (`panelReady` of `waiting.ts`).
export function topBlockedQuery(range: OverviewRange, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.topBlocked(range),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<TopBlockedRead> => {
      const span = rangeOf(range, Date.now())
      return { ...span, ...unwrap(await readTopBlocked({ ...span, limit: TOP_LIMIT }, signal, send)) }
    },
  }
}
