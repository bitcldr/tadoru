// Which setting of a settings form takes the focus. After a save, a field that the server refused
// opens its tab and takes the focus. After a merge, the first setting in conflict does the same
// (docs/04-server/01-forms.md).

import type { Refusal } from "../../lib/drafts/outcome.ts"

// What can ask for the focus: the refusal of the last save or check, and the keys in conflict of
// the last merge, as the form has them now.
export type FocusAsk = { refusal: Refusal | null; merged: readonly string[] }

// The key of the setting that takes the focus, or null. served is the ask that last took the
// focus. Only a new refusal or a new merge asks, so a move to another tab after the focus stays
// there, and a read with no conflict under an old refusal moves nothing. A new merge comes first,
// then a new refusal with a field of the form.
export function focusTarget(now: FocusAsk, served: FocusAsk): string | null {
  const [first] = now.merged
  if (first !== undefined && now.merged !== served.merged) return first
  const field = now.refusal?.field ?? null
  if (field !== null && now.refusal !== served.refusal) return field
  return null
}
