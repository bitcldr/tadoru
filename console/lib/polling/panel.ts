// The state of one panel of a page that polls. Each route of a poll cycle
// fills its own panel, so a failed route fails only its panel. A failed poll
// keeps the last data on the screen, and the poll bar names the failure. Only
// a panel that has no data yet shows its own error state (docs/02-monitor/
// 01-polling.md).
import type { Problem } from "../api/problem.ts"

// `data` is the last data that a read gave, or null before the first one
// that worked. `problem` is the problem of the last read, or null.
export type Panel<T> = { data: T | null; problem: Problem | null }

// What one read gave. A Result of lib/api/client.ts fits this type.
export type Outcome<T> = { ok: true; data: T } | { ok: false; problem: Problem }

export const EMPTY_PANEL: Panel<never> = { data: null, problem: null }

// The panel of a query. The query keeps its data after a failed read, as nextPanel does.
export function panelOf<T>(query: { data: T | undefined; error: Problem | null }): Panel<T> {
  return { data: query.data ?? null, problem: query.error }
}

export function nextPanel<T>(panel: Panel<T>, outcome: Outcome<T>): Panel<T> {
  return outcome.ok ? { data: outcome.data, problem: null } : { data: panel.data, problem: outcome.problem }
}

// The problem for the poll bar: the first problem of a panel that still
// shows its last data. A panel without data shows the problem itself.
export function pollFailure(panels: readonly Panel<unknown>[]): Problem | null {
  return panels.find((panel) => panel.data !== null && panel.problem !== null)?.problem ?? null
}
