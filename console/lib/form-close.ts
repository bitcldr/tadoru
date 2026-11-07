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
// - "hold": the form sends, so nothing closes it, and Cancel does not arm.
//   The outcome of the send decides whether the drawer closes.
// - "back": the view shows second in the drawer, so the request goes back to
//   the first view, and the drawer stays (ADR-070.3).
export type CloseStep = "close" | "arm" | "discard" | "hold" | "back"

// What a close by the user does in the view that the drawer shows
// (ADR-070.3):
// - "none": the view shows first, or alone. A close follows ADR-049.4.
// - "back": the view shows second, such as a picker over the form that it
//   fills, and loses nothing that the user typed. Each close goes back at
//   once.
// - "backLoses": the view shows second, and a back loses what the user typed
//   in it, such as the form of a known list. Where the view holds a change,
//   the first close arms the button, and the second goes back. It never
//   discards and closes.
export type Back = "none" | "back" | "backLoses"

// The back of a view: whether it gives `onBack`, and whether it gives
// `backLoses` with it. A view with no `onBack` has no back, so `backLoses`
// alone changes nothing.
export function backOf(hasBack: boolean, loses = false): Back {
  if (!hasBack) return "none"
  return loses ? "backLoses" : "back"
}

// A click on Cancel, or on "Back" in its place. `sending` is true while the
// form waits for the answer of the server, or reads a file before it sends.
export function cancelStep(edited: boolean, state: CancelState, sending = false, back: Back = "none"): CloseStep {
  if (sending) return "hold"
  if (back === "back") return "back"
  if (!edited) return back === "none" ? "close" : "back"
  if (state === "idle") return "arm"
  return back === "none" ? "discard" : "back"
}

// Any other way to close: Escape, a click outside, the close button, a swipe
// or the back gesture. A close by code closes, also in a view with a back.
export function closeStep(
  reason: CloseReason,
  edited: boolean,
  state: CancelState,
  sending = false,
  back: Back = "none",
): CloseStep {
  return closeByUser(reason) ? cancelStep(edited, state, sending, back) : "close"
}

// True when the drawer tries to hold a request to close: to arm Cancel, to go
// back to the first view, or while the form sends.
export function holds(step: CloseStep): boolean {
  return step === "arm" || step === "hold" || step === "back"
}

// What the drawer does with a request to close, after it tried to hold it:
// - "close": the page closes the form.
// - "arm": Cancel becomes "Discard changes", with the focus on it.
// - "stay": nothing changes, because the form sends.
// - "back": the view runs `onBack`, and the first view shows again.
// The back gesture of Android cannot be held (`held` is false), so the drawer
// closes anyway, also while the form sends and in a view with a back. Then
// the page closes the form too, so that it does not stay open with no drawer.
export function closeAction(step: CloseStep, held: boolean): "close" | "arm" | "stay" | "back" {
  if (!holds(step) || !held) return "close"
  if (step === "arm" || step === "back") return step
  return "stay"
}

// The state of Cancel after a step. It also starts "idle" with each open of
// the drawer. After a back, the first view shows its own Cancel, unarmed.
export function stateAfter(step: CloseStep): CancelState {
  return step === "arm" ? "armed" : "idle"
}

// How Cancel looks: "outline" for "Cancel", "destructive" for "Discard
// changes", and "outlineRed" for "Discard changes" in a form whose own action
// is destructive, such as "Replace records". There the outline stays and only
// the text turns red, so the footer does not show two red actions. The
// maintainer chose this on 2026-11-02.
export type CancelLook = "outline" | "destructive" | "outlineRed"

export function cancelLook(state: CancelState, destructive: boolean): CancelLook {
  if (state === "idle") return "outline"
  return destructive ? "outlineRed" : "destructive"
}

// The word of Cancel before a close asks, as a key of `feedback`: "cancel" in
// a form, "back" in a review before a save, and "close" in a view that shows
// what the server made, such as a new token, where nothing is left to cancel.
export type IdleWord = "cancel" | "back" | "close"

// The words of an armed Cancel, as keys of common.json: the word of the
// button, and the line beside it that says what a second click does. A view
// that loses something of its own on a close, such as a new token that the
// server shows once, gives its own words. So does a view with `backLoses`,
// whose armed button goes back and does not close: "Discard and go back",
// with the line "Click again to go back without your changes." (ADR-070.3).
// The feature keeps those words (ADR-070.4).
export type ArmedWords = { word: string; line: string }

export const DISCARD_WORDS: ArmedWords = { word: "feedback.discardChanges", line: "feedback.discardAgain" }

// The word of Cancel, as a key of common.json: its idle word, or the armed
// word. A review holds no change, so its "Back" does not arm. A second view
// with `backLoses` arms its "Back" where it holds a change, and then the
// armed word that the view gives wins over "Back".
export function cancelWord(state: CancelState, idle: IdleWord, armed: ArmedWords = DISCARD_WORDS): string {
  return state === "armed" ? armed.word : `feedback.${idle}`
}

// The line beside Cancel, as a key of common.json: the armed line, or none.
export function armedLine(state: CancelState, armed: ArmedWords = DISCARD_WORDS): string | null {
  return state === "armed" ? armed.line : null
}

// The state of Cancel after the focus leaves it. The armed state ends when
// the focus moves to another control, such as a field to change the form, or
// the close button. A click on the page outside the drawer moves the focus
// to no control, so Cancel stays armed, and that click discards.
export function afterBlur(state: CancelState, toControl: boolean): CancelState {
  return toControl ? "idle" : state
}

// The state of Cancel after the Cancel that the drawer shows goes, such as
// when a review takes the place of its form, or the form comes back. The
// Cancel that shows next says "Cancel". The armed state cannot wait for a
// blur: a browser that does not focus a clicked button, such as Safari and
// Firefox on macOS, gives a blur to no control when the user clicks "Back".
export function afterGone(): CancelState {
  return "idle"
}

// The flags of the footer of a review before a save, which opens from the
// save bar of a page, such as the review of the records of a zone or of the
// lists of the Blocklists page. The review holds no change of its own, so it
// is never edited: "Back" and each close by the user close it at once, and
// the draft stays on the page. While the save sends, nothing closes it.
export function reviewFooter(saving: boolean): { edited: false; sending: boolean } {
  return { edited: false, sending: saving }
}

// True when a form of flat inputs, such as the form of a source or of an
// entry of a list of tables, holds something other than what it opened with,
// so a close asks first (ADR-049). A change that the user takes back is no
// change, and an input that the form did not open with counts as empty.
export function inputsEdited(
  opened: Readonly<Record<string, string | boolean>>,
  now: Readonly<Record<string, string | boolean>>,
): boolean {
  const keys = new Set([...Object.keys(opened), ...Object.keys(now)])
  return [...keys].some((key) => (opened[key] ?? "") !== (now[key] ?? ""))
}

// Whether "Done" or the action of a form runs. It runs only while the drawer
// is open. While the drawer slides out, its popup still takes a click, and
// that click does nothing: it adds no entry and sends no save.
export function takesDone(open: boolean): boolean {
  return open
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
