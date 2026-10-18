// "Refresh all" of the blocklists page. The server has no route that
// refreshes every source in one request, and it runs one pass at a time. So
// the console sends one refresh after the other, in the order of the page,
// and stops at the first failure (ADR-021). The page gives the refresh
// function, so a test gives a stub. The design is in
// docs/03-filter/02-blocklists.md.
import type { PassAnswer, SourceReport } from "../api/blocklists.ts"
import type { Result } from "../api/client.ts"
import type { Problem } from "../api/problem.ts"
import type { Phrase } from "../phrase.ts"

export type Refresh = (id: string) => Promise<Result<PassAnswer>>

// Why the run stopped before the last id:
// - problem: the refresh of `id` failed. A 409 `pass-running` from the timer
//   of the server is a failure too.
// - running: the pass of `id` took longer than the server waits, and goes on.
//   The next refresh gets a 409 while that pass goes on.
// - aborted: the signal stopped the run, such as when the user left the page.
//   A signal that stops during the last refresh gives aborted too.
export type RefreshStop =
  { kind: "problem"; id: string; problem: Problem } | { kind: "running"; id: string } | { kind: "aborted" }

// `done` holds the report of each source that the run refreshed, in order.
// `stopped` is absent when every id was refreshed.
export type RefreshAllOutcome = { done: SourceReport[]; stopped?: RefreshStop }

// The toast at the end of a run. `problem` is the problem of the server for
// the `failed` toast. `detail` is a second line, or null.
export type RefreshAllSummary = Phrase & {
  toast: "saved" | "info" | "failed"
  problem: Problem | null
  detail: Phrase | null
}

// Sends `refresh(id)` for each id, one after the other, never two at once.
// The signal stops the run before the next id. `onProgress` runs before each
// refresh with its place in the run, from 1, such as (2, 3) for "Refreshing
// 2 of 3".
export async function refreshAll(
  ids: readonly string[],
  refresh: Refresh,
  signal: AbortSignal,
  onProgress: (current: number, total: number) => void,
): Promise<RefreshAllOutcome> {
  const done: SourceReport[] = []
  for (const [index, id] of ids.entries()) {
    if (signal.aborted) return { done, stopped: { kind: "aborted" } }
    onProgress(index + 1, ids.length)
    const result = await refresh(id)
    if (!result.ok) return { done, stopped: { kind: "problem", id, problem: result.problem } }
    if (result.data.kind === "running") return { done, stopped: { kind: "running", id } }
    done.push(result.data.source)
  }
  if (signal.aborted) return { done, stopped: { kind: "aborted" } }
  return { done }
}

// The one toast at the end of a run of `count` ids: "3 lists refreshed", or
// "2 of 3 lists refreshed. far-away stopped the run." An aborted run gives
// null, because the user has left the page.
export function refreshAllSummary(outcome: RefreshAllOutcome, count: number): RefreshAllSummary | null {
  const { done, stopped } = outcome
  if (!stopped) {
    return { key: "blocklists.refreshed", values: { count }, toast: "saved", problem: null, detail: null }
  }
  if (stopped.kind === "aborted") return null
  const phrase = { key: "blocklists.refreshStopped", values: { done: done.length, count, id: stopped.id } }
  if (stopped.kind === "running") {
    return {
      ...phrase,
      toast: "info",
      problem: null,
      detail: { key: "blocklists.running", values: { id: stopped.id } },
    }
  }
  return { ...phrase, toast: "failed", problem: stopped.problem, detail: null }
}
