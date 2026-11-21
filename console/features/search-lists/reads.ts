// The search of the lists, as a query of the cache of queries (07-server-state.md, "Query keys").
// Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { type SearchAsk, searchLists } from "../../lib/api/search.ts"
import { busyRetryMs } from "../../lib/busy-retry.ts"

// The problem type of a 429 of another search. The guard of the credentials answers 429 too, with
// another type, and a second try at once does not help it.
const SEARCH_BUSY = "/problems/search-busy"

// Whether another search runs on the server. The page shows its own words for it.
export function isSearchBusy(problem: Problem): boolean {
  return problem.status === 429 && problem.type === SEARCH_BUSY
}

// How the page shows a failed search. `refused`: a 400 that names a parameter, under the form.
// `no-client`: clients.toml lost the device, under the field. `busy`: another search runs.
// `unavailable`: nothing answers searches now. Any other problem shows as it comes.
export type SearchFailure = "refused" | "no-client" | "busy" | "unavailable" | "other"

const FAILURES: Readonly<Record<string, SearchFailure>> = {
  "400 /problems/bad-request": "refused",
  "404 /problems/no-client": "no-client",
  [`429 ${SEARCH_BUSY}`]: "busy",
  "503 /problems/search-unavailable": "unavailable",
}

export function searchFailure(problem: Problem): SearchFailure {
  return FAILURES[`${problem.status} ${problem.type}`] ?? "other"
}

// The query of a search. Its key says whether the device is an address or a name, because the two
// can hold the same text. A search that the page stopped still runs on the server, so the first
// search-busy gets one more search after a second (busyRetryMs), the second that the server asks
// for in Retry-After.
export function searchQuery(ask: SearchAsk, send?: typeof fetch) {
  const [by, device] = ask.device === undefined ? (["name", ask.client] as const) : (["address", ask.device] as const)
  // The key holds each part of ask: its name, its type, and its device or client as by and device.
  // The rule cannot follow by and device back to ask, so it asks for ask whole.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.blockingSearch(ask.name, by, device, ask.type ?? null),
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await searchLists(ask, signal, send)),
    retry: (failures: number, problem: Problem) => isSearchBusy(problem) && busyRetryMs(problem, failures) !== null,
    retryDelay: (failures: number, problem: Problem) => busyRetryMs(problem, failures) ?? 0,
  }
}
