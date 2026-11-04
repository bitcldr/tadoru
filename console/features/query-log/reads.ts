// The reads and the clear of the query log, on the cache of queries (07-server-state.md, "What
// each rule of today becomes"). Each page is a query under ["queries", { ...filters, before }]
// (ADR-053). The poll reads the newest page again through its query, or counts the new rows and
// merges the count into it. Tests give their own fetch as the last parameter.
import type { MutationFunctionContext, QueryClient, QueryFunctionContext } from "@tanstack/query-core"

import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import { type Cleared, clearColumn, type ClearColumn, readQueries } from "../../lib/api/queries.ts"
import type { LogFilters } from "../../lib/polling/log-filters.ts"
import { readsAgain } from "./clear.ts"
import { applyCount, firstLog, type LogPage, type Place, pollPlan } from "./log.ts"
import { pageRead } from "./paging.ts"

// The key of a page. `before` is null for the newest page. The key of the filters alone is a
// prefix of the key of each of their pages.
export function pageKey(filters: LogFilters, before: string | null) {
  return keys.queryPage({ ...filters, before })
}

// The query of one page. A page with a cursor gives the same rows at each read, so it is never
// stale, and "Newer" shows it again with no read while the walk keeps it in the cache.
export function pageQuery(filters: LogFilters, before: string | null, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: pageKey(filters, before),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<LogPage> =>
      firstLog(unwrap(await readQueries(pageRead(filters, before, Date.now()), signal, send))),
    staleTime: before === null ? 0 : Infinity,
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
// null. A stopped read gives null, because the page has closed or has new filters.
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
