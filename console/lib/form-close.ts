// The rules of a form drawer (components/forms/form-drawer.tsx, ADR-049).

import type { Drawer } from "@base-ui/react/drawer"

export type CloseReason = Drawer.Root.ChangeEventReason

// The closes that code starts, not the user.
const BY_CODE: ReadonlySet<CloseReason> = new Set(["imperative-action", "none"])

// True when the user asks to close the drawer: Escape, a click outside, the
// close button, a swipe or the back gesture of a phone. Such a request drops
// an action that the form still waits to run, such as "Add to changes" while
// the data of PEM text is still to come.
export function closeByUser(reason: CloseReason): boolean {
  return !BY_CODE.has(reason)
}

// "Cancel" of the form drawer: "idle" says "Cancel", and "armed" says
// "Discard changes", with a line under it that says what a second click does.
export type CancelState = "idle" | "armed"

// What a request to close does:
// - "close": the form holds no change, or code closes the drawer.
// - "arm": the form holds a change. The drawer stays, and Cancel becomes
//   "Discard changes", with the focus on it.
// - "discard": Cancel was armed, so the request confirms. The drawer closes
//   and drops the changes.
export type CloseStep = "close" | "arm" | "discard"

// A click on Cancel.
export function cancelStep(edited: boolean, state: CancelState): CloseStep {
  if (!edited) return "close"
  return state === "armed" ? "discard" : "arm"
}

// Any other way to close: Escape, a click outside, the close button, a swipe
// or the back gesture. A close by code closes.
export function closeStep(reason: CloseReason, edited: boolean, state: CancelState): CloseStep {
  return closeByUser(reason) ? cancelStep(edited, state) : "close"
}

// What follows an "arm", after the drawer tried to hold the close. The back
// gesture of Android cannot be held, so the drawer closes anyway. Then the
// page closes the form too, so that it does not stay open with no drawer.
export function afterHold(held: boolean): "arm" | "close" {
  return held ? "arm" : "close"
}

// The state of Cancel after a step. It also starts "idle" with each open of
// the drawer.
export function stateAfter(step: CloseStep): CancelState {
  return step === "arm" ? "armed" : "idle"
}

// The state of Cancel after the focus leaves it. The armed state ends when
// the focus moves to another control, such as a field to change the form, or
// the close button. A click on the page outside the drawer moves the focus
// to no control, so Cancel stays armed, and that click discards.
export function afterBlur(state: CancelState, toControl: boolean): CancelState {
  return toControl ? "idle" : state
}

// The item of a drawer, such as the record that the form edits, and the count
// of the opens. The drawer keeps the last item while it slides out, so its
// form does not go away during the slide. The count is the key of the form,
// so an open during the slide starts a new form.
export type Shown<T> = { item: T; opens: number } | null

// The shown item after a render with `item`, the item to open or null.
export function nextShown<T>(shown: Shown<T>, item: T | null): Shown<T> {
  if (item === null || item === shown?.item) return shown
  return { item, opens: (shown?.opens ?? 0) + 1 }
}
