// The reads and the clear of the query log, on the cache of queries (07-server-state.md, "What
// each rule of today becomes"). The first page is a query under ["queries", filters]. The poll,
// "Load older queries" and "Show the newest" read around it and merge their rows into it, because
// a read of the first page again would drop the older rows (ADR-019). Tests give their own fetch
// as the last parameter.
import type { MutationFunctionContext, QueryClient, QueryFunctionContext } from "@tanstack/query-core"

import { type Result, unwrap } from "../../lib/api/client.ts"
import { keys, startChange } from "../../lib/api/keys.ts"
import { BAD_CURSOR_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import { type Cleared, clearColumn, type ClearColumn, readQueries } from "../../lib/api/queries.ts"
import type { LogFilters } from "../../lib/polling/log-filters.ts"
import { readsAgain } from "./clear.ts"
import { applyCount, applyNewer, applyOlder, firstLog, type LogState, olderQuery, pollPlan } from "./log.ts"
import { firstPage } from "./paging.ts"

export function logQuery(filters: LogFilters, send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.queryPage(filters),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<LogState> =>
      firstLog(unwrap(await readQueries(firstPage(filters, Date.now()), signal, send)), filters),
  }
}

// Puts the answer of a read into the first page. `next` gives the same state when the answer no
// longer fits the rows, such as after "Show the newest", and nothing changes then. A reset, such
// as by a clear, drops the rows, so nothing changes either, and the read of the reset goes on.
// Else a read of the first page in flight stops first, so it cannot land over the merge.
async function merge(client: QueryClient, filters: LogFilters, next: (state: LogState) => LogState) {
  const queryKey = keys.queryPage(filters)
  const fits = (state: LogState | undefined) => state !== undefined && next(state) !== state
  if (!fits(client.getQueryData<LogState>(queryKey))) return
  await client.cancelQueries({ queryKey, exact: true })
  client.setQueryData<LogState>(queryKey, (state) => (state !== undefined && fits(state) ? next(state) : undefined))
}

// A cursor that the server refuses, such as after a restore of the query log, cannot go on. The
// first page is read again, with no toast and no failure of the poll. Any other problem stays.
async function restartOnBadCursor(client: QueryClient, filters: LogFilters, problem: Problem) {
  if (problem.type !== BAD_CURSOR_PROBLEM_TYPE) return problem
  await client.resetQueries({ queryKey: keys.queryPage(filters), exact: true })
  return null
}

// The current rows of the first page, or undefined before the first read.
export function logOf(client: QueryClient, filters: LogFilters): LogState | undefined {
  return client.getQueryData<LogState>(keys.queryPage(filters))
}

// One poll (pollPlan). With no row, it reads the first page through its query, and joins a read
// of it in flight. That read keeps its problem in the query. Else it reads the newer rows and
// merges them. Under a sort, it counts the rows written since, and the table does not change. A
// refused cursor reads the first page again (restartOnBadCursor). It
// gives the problem of a failed read of newer rows, or null. `atTop` is asked
// when the answer lands. A stopped read gives null, because the page has closed or has new filters.
export async function pollLog(
  client: QueryClient,
  filters: LogFilters,
  atTop: () => boolean,
  signal: AbortSignal,
  send?: typeof fetch,
): Promise<Problem | null> {
  const plan = pollPlan(logOf(client, filters) ?? null, filters, Date.now())
  if (plan.kind === "wait") return null
  if (plan.kind === "first") {
    const queryKey = keys.queryPage(filters)
    await client.refetchQueries({ queryKey, exact: true, type: "active" }, { cancelRefetch: false })
    return null
  }
  if (plan.kind === "count") {
    const { step } = plan
    const result = await readQueries(step.query, signal, send)
    if (signal.aborted) return null
    if (!result.ok) return restartOnBadCursor(client, filters, result.problem)
    await merge(client, filters, (state) => applyCount(state, step, result.data))
    return null
  }
  const result = await readQueries(plan.step.query, signal, send)
  if (signal.aborted) return null
  if (!result.ok) return result.problem
  const top = atTop()
  await merge(client, filters, (state) => applyNewer(state, plan.step, result.data, top))
  return null
}

// "Load older queries", or "Load more queries" under a sort. With no older read left, the log is
// complete. It gives the problem of a failed read, or null, also for a stopped read and for a
// refused cursor, which reads the first page again.
export async function readOlder(
  client: QueryClient,
  filters: LogFilters,
  signal: AbortSignal,
  send?: typeof fetch,
): Promise<Problem | null> {
  const state = logOf(client, filters)
  if (state === undefined) return null
  const step = olderQuery(state, filters, Date.now())
  if (step === null) {
    await merge(client, filters, (now) => ({ ...now, complete: true }))
    return null
  }
  const result = await readQueries(step.query, signal, send)
  if (signal.aborted) return null
  if (!result.ok) return restartOnBadCursor(client, filters, result.problem)
  await merge(client, filters, (now) => applyOlder(now, step, result.data))
  return null
}

// "Show the newest", after more than a full page of new rows, or "Sort again" under a sort: the
// first page is read again, and it replaces the rows. It replaces only the rows of its start, so
// a late answer after a reset, such as by a clear, never brings the cleared rows back. With no
// rows, it reads nothing. It gives the problem of a failed read, or null.
export async function readNewest(
  client: QueryClient,
  filters: LogFilters,
  signal: AbortSignal,
  send?: typeof fetch,
): Promise<Problem | null> {
  const from = logOf(client, filters)
  if (from === undefined) return null
  const result = await readQueries(firstPage(filters, Date.now()), signal, send)
  if (signal.aborted) return null
  if (!result.ok) return result.problem
  await merge(client, filters, (state) => (state.origin === from.origin ? firstLog(result.data, filters) : state))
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
