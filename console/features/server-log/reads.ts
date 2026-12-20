// The reads of the server log, on the cache of queries. Each page is a query under
// ["logs", { ...filters, before }]. The poll reads the newest page again through its query, or
// counts the new lines and merges the count into it. Tests give their own fetch as the last
// parameter.
import type { QueryClient, QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import { readLogs } from "../../lib/api/logs.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { busyRetryMs } from "../../lib/busy-retry.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import type { ServerLogFilters, ServerLogLevel } from "../../lib/polling/server-log-filters.ts"
import {
  applyCount,
  firstPage,
  type LogPage,
  logRead,
  type Place,
  type PollOutcome,
  pollPlan,
  restartedAt,
} from "./lines.ts"

// The problem type of a 429 of a third read of the log. The guard of the credentials answers 429
// too, with another type, and a second try at once does not help it.
const LOGS_BUSY = "/problems/logs-busy"

// Whether two other reads of the log run on the server.
export function isLogsBusy(problem: Problem): boolean {
  return problem.status === 429 && problem.type === LOGS_BUSY
}

// The problem type of a server that keeps no ring, or of a connection that cannot watch the
// delivery of a page.
const LOGS_UNAVAILABLE = "/problems/logs-unavailable"

// Whether the server cannot give its recent lines now. The page shows its own words for it.
export function isLogsUnavailable(problem: Problem): boolean {
  return problem.status === 503 && problem.type === LOGS_UNAVAILABLE
}

// The words of the page for a refusal that it knows: two other reads of the log, and a server
// that keeps no ring. The words of the server stay as the detail of the second, and its title
// where it gives no detail. Any other problem shows as it comes.
export function shownProblem(problem: Problem, t: Translate): Problem {
  if (isLogsBusy(problem)) return { ...problem, title: t("serverLog.busy"), detail: undefined }
  if (isLogsUnavailable(problem))
    return { ...problem, title: t("serverLog.unavailable"), detail: problem.detail ?? problem.title }
  return problem
}

// The keys of the newest page with no line of the level. A quieter level can show more lines,
// except under Trace, the quietest. Under a text or a source, the page says which of them no line
// matches, and another text or source can show more lines at every level.
export function emptyText(
  level: ServerLogLevel,
  filtered: { text: boolean; source: boolean } = { text: false, source: false },
): { title: string; description: string | null } {
  if (filtered.text || filtered.source) {
    const title = !filtered.source
      ? "serverLog.emptyByText"
      : !filtered.text
        ? "serverLog.emptyBySource"
        : "serverLog.emptyByBoth"
    return { title, description: level === "trace" ? "serverLog.emptyOther" : "serverLog.emptyOtherQuieter" }
  }
  return { title: "serverLog.empty", description: level === "trace" ? null : "serverLog.emptyQuieter" }
}

// The key of a page. `before` is null for the newest page. The key of the filters alone is a
// prefix of the key of each of their pages.
export function pageKey(filters: ServerLogFilters, before: string | null) {
  return keys.logPage({ ...filters, before })
}

// The query of one page. The lines older than a cursor do not change while the ring holds them,
// so a page with a cursor is never stale. The first logs-busy gets one more read after a second
// (busyRetryMs), the second that the server asks for in Retry-After. busyRetryMs reads any 429,
// so the type is checked first.
export function pageQuery(filters: ServerLogFilters, before: string | null, send?: typeof fetch) {
  return {
    queryKey: pageKey(filters, before),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<LogPage> =>
      firstPage(unwrap(await readLogs(logRead(filters, before, Date.now()), signal, send))),
    staleTime: before === null ? 0 : Infinity,
    retry: (failures: number, problem: Problem) => isLogsBusy(problem) && busyRetryMs(problem, failures) !== null,
    retryDelay: (failures: number, problem: Problem) => busyRetryMs(problem, failures) ?? 0,
  }
}

// The newest page, or undefined before its first read.
export function newestOf(client: QueryClient, filters: ServerLogFilters): LogPage | undefined {
  return client.getQueryData<LogPage>(pageKey(filters, null))
}

// "Show the newest" and "Back to newest": the newest page reads again. A read in flight goes on,
// and this one joins it. It gives true where the new read comes from a new run of the server
// (restartedAt), so the page shows the note of a restart.
export async function readNewest(client: QueryClient, filters: ServerLogFilters): Promise<boolean> {
  return newRunAfter(client, filters, () =>
    client.refetchQueries({ queryKey: pageKey(filters, null), exact: true }, { cancelRefetch: false }),
  )
}

// Runs a read of the newest page, and says whether its newest line is of a new run of the server.
async function newRunAfter(client: QueryClient, filters: ServerLogFilters, read: () => Promise<void>) {
  const before = newestOf(client, filters)
  await read()
  const after = newestOf(client, filters)
  return after !== undefined && restartedAt(before, after)
}

// "Older" from the newest page: a read of the newest page in flight stops, and the page keeps the
// copy whose `older` the walk takes. So no line falls between the newest page and the older one.
export function leaveNewest(client: QueryClient, filters: ServerLogFilters): Promise<void> {
  return client.cancelQueries({ queryKey: pageKey(filters, null), exact: true })
}

// A restart of the server ends the walk. The pages with a cursor go with no
// read, and the newest page reads again. The panel sets the walk to the newest
// page first.
export function restartServerLog(client: QueryClient, filters: ServerLogFilters): Promise<void> {
  client.removeQueries({
    queryKey: keys.logPage(filters),
    predicate: (query) => (query.queryKey[1] as { before?: unknown } | undefined)?.before != null,
  })
  return client.resetQueries({ queryKey: pageKey(filters, null), exact: true })
}

// One poll (pollPlan). `first` reads the newest page through its query, and joins a read of it in
// flight. That read keeps its problem in the query. `count` counts the lines since the last count,
// and the lines do not move. It gives "restarted" where the server started again, with no failure,
// and the panel then restarts the walk (restartServerLog). It gives the problem of a failed count,
// or null. A stopped read gives null, because the page has closed or has new filters.
export async function pollServerLog(
  client: QueryClient,
  filters: ServerLogFilters,
  place: Place,
  signal: AbortSignal,
  send?: typeof fetch,
): Promise<PollOutcome> {
  const plan = pollPlan(newestOf(client, filters), filters, place, Date.now())
  if (plan.kind === "wait") return null
  if (plan.kind === "first") {
    const newRun = await newRunAfter(client, filters, () =>
      client.refetchQueries(
        { queryKey: pageKey(filters, null), exact: true, type: "active" },
        { cancelRefetch: false },
      ),
    )
    return newRun && !signal.aborted ? "newRun" : null
  }
  const { step } = plan
  const result = await readLogs(step.ask, signal, send)
  if (signal.aborted) return null
  if (!result.ok) return result.problem
  if (result.data.reset) return "restarted"
  client.setQueryData<LogPage>(pageKey(filters, null), (page) => page && applyCount(page, step, result.data))
  return null
}
