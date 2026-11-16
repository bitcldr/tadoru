// The reads and the clear of the query log, on the cache of queries (07-server-state.md, "What
// each rule of today becomes"). Each page is a query under ["queries", { ...filters, before }]
// (ADR-053). The poll reads the newest page again through its query, or counts the new rows and
// merges the count into it. Tests give their own fetch as the last parameter.
import {
  keepPreviousData,
  type MutationFunctionContext,
  type QueryClient,
  type QueryFunctionContext,
} from "@tanstack/query-core"

import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import { type Cleared, clearColumn, type ClearColumn, readQueries } from "../../lib/api/queries.ts"
import { readTop } from "../../lib/api/stats.ts"
import { busyRetryMs } from "../../lib/busy-retry.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { type LogFilters, type LogRange, logSpan } from "../../lib/polling/log-filters.ts"
import { topRows } from "../../lib/top-rows.ts"
import { readsAgain } from "./clear.ts"
import { applyCount, firstLog, type LogPage, type Place, pollPlan } from "./log.ts"
import { pageRead } from "./paging.ts"

// The key of a page. `before` is null for the newest page. The key of the filters alone is a
// prefix of the key of each of their pages.
export function pageKey(filters: LogFilters, before: string | null) {
  return keys.queryPage({ ...filters, before })
}

// The problem type of a 429 of a read that got no place within a second. The server runs two
// reads at once that can pass over many rows: a page with a filter other than the device alone,
// a page sorted by duration, an older page, and a count with a filter or a range (decision 633,
// task 22 of server 11.04). The guard of the credentials answers 429 too, with another type, and a
// second try at once does not help it.
const LOG_BUSY = "/problems/busy"

// Whether other reads held both places of the query log on the server.
function isLogBusy(problem: Problem): boolean {
  return problem.status === 429 && problem.type === LOG_BUSY
}

// The words of the page for a read that got no place. Any other problem shows as it comes.
export function shownProblem(problem: Problem, t: Translate): Problem {
  return isLogBusy(problem) ? { ...problem, title: t("queries.busy"), detail: undefined } : problem
}

// The query of one page. A page with a cursor gives the same rows at each read, so it is never
// stale, and "Newer" shows it again with no read while the walk keeps it in the cache. The first
// busy of any page gets one more read after a second (busyRetryMs), the second that the server
// asks for in Retry-After. busyRetryMs reads any 429, so the type is checked first.
export function pageQuery(filters: LogFilters, before: string | null, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: pageKey(filters, before),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<LogPage> =>
      firstLog(unwrap(await readQueries(pageRead(filters, before, Date.now()), signal, send))),
    staleTime: before === null ? 0 : Infinity,
    retry: (failures: number, problem: Problem) => isLogBusy(problem) && busyRetryMs(problem, failures) !== null,
    retryDelay: (failures: number, problem: Problem) => busyRetryMs(problem, failures) ?? 0,
  }
}

// How many devices the device field offers.
const OFFERED_DEVICES = 10

// The busiest devices of the range of the log, which the device field offers. The list is only an
// offer, so a failed read leaves it empty and the user can still type an address. The overview
// reads its own top list of devices under another key, because its ranges have the same names.
export function offeredQuery(range: LogRange, send?: typeof fetch, now: () => number = Date.now) {
  // send and now are the fetch and the clock of a test. They stay out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.logDevices(range),
    // A new range keeps the offer of the range before until its own read comes.
    placeholderData: keepPreviousData,
    queryFn: async ({ signal }: QueryFunctionContext): Promise<string[]> => {
      const read = { list: "devices" as const, ...logSpan(range, now()), limit: OFFERED_DEVICES }
      return topRows(unwrap(await readTop(read, signal, send)).ranks).map((row) => row.key)
    },
  }
}

// The newest page, or undefined before its first read.
export function newestOf(client: QueryClient, filters: LogFilters): LogPage | undefined {
  return client.getQueryData<LogPage>(pageKey(filters, null))
}

// "Show the newest", "Sort again" and "Back to newest": the newest page reads again. A read in
// flight goes on, and this one joins it.
export function readNewest(client: QueryClient, filters: LogFilters): Promise<void> {
  return client.refetchQueries({ queryKey: pageKey(filters, null), exact: true }, { cancelRefetch: false })
}

// A refused cursor ends the walk. The pages with a cursor go with no read, and the newest page reads
// again and gives a new `before`. So the refused cursor is never sent again. The panel sets the walk
// to the newest page first.
export function restartLog(client: QueryClient, filters: LogFilters): Promise<void> {
  client.removeQueries({
    queryKey: keys.queryPage(filters),
    predicate: (query) => (query.queryKey[1] as { before?: unknown } | undefined)?.before != null,
  })
  return client.resetQueries({ queryKey: pageKey(filters, null), exact: true })
}

// "Older" from the newest page: a read of the newest page in flight stops, and the page keeps the
// copy whose `before` the walk takes. So "Newer" comes back to the rows just above the older page.
export function leaveNewest(client: QueryClient, filters: LogFilters): Promise<void> {
  return client.cancelQueries({ queryKey: pageKey(filters, null), exact: true })
}

// One poll (pollPlan). `first` reads the newest page through its query, and joins a read of it
// in flight. That read keeps its problem in the query. `count` counts the rows written since the
// newest page, and the rows do not move. It gives "refused" for a refused cursor, with no failure,
// and the panel then restarts the walk (restartLog). It gives the problem of a failed count, or
// null. A busy count gets no second try, and the next poll counts again from the same `after`. A
// stopped read gives null, because the page has closed or has new filters.
export async function pollLog(
  client: QueryClient,
  filters: LogFilters,
  place: Place,
  signal: AbortSignal,
  send?: typeof fetch,
): Promise<Problem | "refused" | null> {
  const plan = pollPlan(newestOf(client, filters), filters, place, Date.now())
  if (plan.kind === "wait") return null
  if (plan.kind === "first") {
    await client.refetchQueries(
      { queryKey: pageKey(filters, null), exact: true, type: "active" },
      { cancelRefetch: false },
    )
    return null
  }
  const { step } = plan
  const result = await readQueries(step.query, signal, send)
  if (signal.aborted) return null
  if (!result.ok) return result.problem.type === BAD_CURSOR_PROBLEM_TYPE ? "refused" : result.problem
  client.setQueryData<LogPage>(pageKey(filters, null), (page) => page && applyCount(page, step, result.data))
  return null
}

export type ClearAsk = { column: ClearColumn; purge: boolean }

// The clear of a column. It keeps the session of its start (startChange). `answered` gets each
// answer, for its toast, also after the page closed. After a clear, and after a failure that can
// have changed the rows (readsAgain), the page drops its rows and reads the first page again.
export function clearChange(answered: (result: Result<Cleared>) => void, send?: typeof fetch) {
  return {
    mutationFn: ({ column, purge }: ClearAsk) => clearColumn(column, purge, send),
    onMutate: (_ask: ClearAsk, { client }: MutationFunctionContext) => startChange(client),
    onSuccess: (result: Result<Cleared>, _ask: ClearAsk, apply: ReturnType<typeof startChange> | undefined) => {
      answered(result)
      if (apply && readsAgain(result.ok ? null : result.problem)) void apply({ kind: "log-clear" })
    },
  }
}
