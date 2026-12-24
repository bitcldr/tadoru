// An outcome of a save of a zone that stays unknown. A try with no answer can have landed. A later
// answer that says nothing of the change leaves that open: a slow body, a full quota, a server that
// cannot take the change now or that failed, no session and no right.
import type { Problem } from "../../lib/api/problem.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"

const SAYS_NOTHING: ReadonlySet<number> = new Set([401, 403, 408, 429])

// Whether the last answer of an unknown outcome has words of its own, which say what stops the next try.
export function hasWords({ status }: Problem): boolean {
  return status >= 500 || SAYS_NOTHING.has(status)
}

// The outcome of one send. `unknown` says that an earlier send of the same request can have landed.
export function outcomeAfter<T>(outcome: SentOutcome<T>, unknown: boolean): SentOutcome<T> {
  if (outcome.kind !== "failed" || !(unknown || outcome.afterNoAnswer)) return outcome
  const { problem } = outcome
  return problem.status === 0 || hasWords(problem) ? { kind: "unknown", problem } : outcome
}
