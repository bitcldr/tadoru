// "Refresh all" of the blocklists page. One request, POST /api/blocking/refresh,
// reads every source on the server, one after the other (ADR-044). The page
// gives the refresh and the read, so a test gives stubs. The design is in
// docs/03-filter/02-blocklists.md.
import type { RunAnswer, SourceReport, SourceRun } from "../../lib/api/blocklists.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { isNotRunning, type PassToast } from "./view.ts"

// What the run did:
// - done: the server answered 200 with one row for each source.
// - ended: the server answered 202, and a later read showed a newer pass of
//   every source. `refreshed` counts those passes.
// - late: the server answered 202, and the reads stopped before the run ended.
// - failed: a pass panicked (500 pass-failed). `refreshed` counts the
//   sources that kept their read, or is null where the read after failed.
// - refused: the run did not start or its outcome is unknown, such as a 409
//   pass-running, a 503 or a network failure. `started` says that the server
//   answered 202 first, and a read after it failed for good.
// - aborted: the signal stopped the run, such as when the user left the page.
export type RunOutcome =
  | { kind: "done"; sources: SourceRun[] }
  | { kind: "ended"; refreshed: number }
  | { kind: "late" }
  | { kind: "failed"; refreshed: number | null; count: number; problem: Problem }
  | { kind: "refused"; problem: Problem; started?: true }
  | { kind: "aborted" }

export type RefreshAllOptions = {
  refresh: () => Promise<Result<RunAnswer>>
  read: (signal: AbortSignal) => Promise<Result<SourceReport[]>>
  signal: AbortSignal
  // Gets each list that a read gave, so the page shows it.
  onRead: (sources: SourceReport[]) => void
  // Runs once, when the server answers 202.
  onGoesOn: () => void
  // Gets the count of the sources with a newer pass, after each read of a
  // run that goes on.
  onProgress: (refreshed: number, total: number) => void
  wait?: (ms: number, signal: AbortSignal) => Promise<void>
  // The most reads after a 202.
  reads?: number
}

// After a 202, the page reads the list every 5 seconds, for 10 minutes at most.
const READ_WAIT_MS = 5000
const MOST_READS = 120

// The sources of `before` whose last pass in `now` is newer: refreshed. The
// sources that are in `now` with no newer pass: left. A source that is not in
// `now` any more is neither, because no pass reads it again.
export function runProgress(
  before: readonly SourceReport[],
  now: readonly SourceReport[],
): { refreshed: number; left: number } {
  let refreshed = 0
  let left = 0
  for (const old of before) {
    const source = now.find((item) => item.id === old.id)
    if (!source) continue
    const at = source.last_attempt?.at
    const was = old.last_attempt?.at
    if (at !== undefined && (was === undefined || at > was)) refreshed += 1
    else left += 1
  }
  return { refreshed, left }
}

// Reads the list, sends the refresh of every source, and on a 202 reads the
// list again until each source shows a newer pass. The first read gives the
// times to compare. Where it fails, the list of the page (`page`) gives them.
export async function refreshAll(page: readonly SourceReport[], options: RefreshAllOptions): Promise<RunOutcome> {
  const { refresh, read, signal, onRead, onGoesOn, onProgress, wait = delay, reads = MOST_READS } = options
  const first = await read(signal)
  if (signal.aborted) return { kind: "aborted" }
  if (first.ok) onRead(first.data)
  const before = first.ok ? first.data : page
  const result = await refresh()
  if (signal.aborted) return { kind: "aborted" }
  if (!result.ok) {
    if (result.problem.type !== PASS_FAILED) return { kind: "refused", problem: result.problem }
    const after = await read(signal)
    if (signal.aborted) return { kind: "aborted" }
    if (!after.ok) return { kind: "failed", refreshed: null, count: before.length, problem: result.problem }
    onRead(after.data)
    const { refreshed } = runProgress(before, after.data)
    return { kind: "failed", refreshed, count: before.length, problem: result.problem }
  }
  if (result.data.kind === "done") return { kind: "done", sources: result.data.sources }
  onGoesOn()
  for (let tries = 0; tries < reads; tries += 1) {
    await wait(READ_WAIT_MS, signal)
    if (signal.aborted) return { kind: "aborted" }
    const now = await read(signal)
    if (signal.aborted) return { kind: "aborted" }
    if (!now.ok) {
      if (isFinal(now.problem)) return { kind: "refused", problem: now.problem, started: true }
      continue
    }
    onRead(now.data)
    const { refreshed, left } = runProgress(before, now.data)
    onProgress(refreshed, before.length)
    if (left === 0) return { kind: "ended", refreshed }
  }
  return { kind: "late" }
}

const PASS_FAILED = "/problems/pass-failed"

// A failed read that a later read cannot fix: nothing reads the lists any
// more, or the session or the role does not allow the read. A network
// failure or a 429 can pass, so the reads go on.
function isFinal(problem: Problem): boolean {
  return isNotRunning(problem) || problem.status === 401 || problem.status === 403
}

// The answers that say that no pass of this request ran: 409, a pass runs
// already, and 503, nothing reads the lists or the server is busy.
const NOTHING_RAN = new Set([409, 503])

// A toast of PassToast, or the words of a problem alone, where the console
// cannot say what the run did.
export type RunToast = PassToast | { toast: "problem"; problem: Problem }

// The one toast at the end of the run. An aborted run gives null, because
// the user has left the page.
export function refreshAllSummary(outcome: RunOutcome): RunToast | null {
  const plain = { problem: null, detail: null }
  switch (outcome.kind) {
    case "done": {
      const ran = outcome.sources.filter((row) => row.outcome === "ran").length
      const count = outcome.sources.length
      const kept = outcome.sources.filter((row) => row.outcome !== "ran").map((row) => row.id)
      if (kept.length === 0) return { key: "blocklists.refreshed", values: { count }, toast: "saved", ...plain }
      return {
        key: "blocklists.refreshPartly",
        values: { done: ran, count },
        toast: "info",
        problem: null,
        detail: { key: "blocklists.notKept", values: { ids: kept.join(", ") } },
      }
    }
    case "ended":
      return { key: "blocklists.refreshed", values: { count: outcome.refreshed }, toast: "saved", ...plain }
    case "late":
      return { key: "blocklists.runLate", values: {}, toast: "info", ...plain }
    case "failed": {
      const { refreshed, count, problem } = outcome
      // Every source with a newer pass gives no count, because a pass of the
      // timer can have read one after the fault.
      if (refreshed === null || refreshed >= count) {
        return { key: "blocklists.refreshFaultUnread", values: {}, toast: "failed", problem, detail: null }
      }
      return {
        key: "blocklists.refreshFault",
        values: { done: refreshed, count },
        toast: "failed",
        problem,
        detail: null,
      }
    }
    case "refused": {
      const { problem, started } = outcome
      if (started || !NOTHING_RAN.has(problem.status)) return { toast: "problem", problem }
      const key = problem.status === 409 ? "blocklists.refreshBusy" : "blocklists.refreshNone"
      return { key, values: {}, toast: "failed", problem, detail: null }
    }
    case "aborted":
      return null
  }
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms)
    signal.addEventListener("abort", done, { once: true })
    function done() {
      clearTimeout(timer)
      signal.removeEventListener("abort", done)
      resolve()
    }
  })
}
