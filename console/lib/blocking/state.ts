// The shared state of the blocking switch: what a read of the poll and the
// answer of a change do to its panel. contexts/blocking.tsx holds the panel,
// and these rules decide each step. Each time is in epoch milliseconds of the
// browser.
import type { BlockingState } from "../api/blocking.ts"
import { mapOutcome, nextPanel, type Outcome, type Panel } from "../polling/panel.ts"
import { type Switch, switchOf } from "./switch.ts"

// The panel after a read of the poll. `now` is the time of the read.
// `started` is the count of countChange when the read started, and `changes`
// is the count now. A read that started before a change works is dropped,
// because its answer is older than the answer of the change.
export function takeRead(
  panel: Panel<Switch>,
  outcome: Outcome<BlockingState>,
  now: number,
  started: number,
  changes: number,
): Panel<Switch> {
  if (changes !== started) return panel
  return nextPanel(
    panel,
    mapOutcome(outcome, (state) => switchOf(state, now)),
  )
}

// The count of the changes that worked, after one more change. A failed
// change does not count, because the state on the server did not change. So
// a read that runs while a change fails keeps its answer.
export function countChange(changes: number, outcome: Outcome<BlockingState>): number {
  return outcome.ok ? changes + 1 : changes
}

// The panel after a change. A change that works gives the new state, with no
// second read. A failed change keeps the panel, because the state on the
// server did not change. The caller shows the problem in a toast.
export function takeChange(panel: Panel<Switch>, outcome: Outcome<BlockingState>, now: number): Panel<Switch> {
  if (!outcome.ok) return panel
  return { data: switchOf(outcome.data, now), problem: null }
}
