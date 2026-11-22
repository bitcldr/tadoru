import assert from "node:assert/strict"
import { test } from "node:test"

import {
  afterBlur,
  afterGone,
  type Back,
  backOf,
  cancelLook,
  cancelStep,
  armedLine,
  cancelWord,
  closeByUser,
  type CloseReason,
  closeAction,
  closeStep,
  holds,
  inputsEdited,
  nextShown,
  reviewFooter,
  type Shown,
  stateAfter,
  takesDone,
} from "../../lib/form-close.ts"

const BY_USER: readonly CloseReason[] = [
  "escape-key",
  "outside-press",
  "close-press",
  "swipe",
  "close-watcher",
  "focus-out",
  "trigger-press",
]
const BY_CODE: readonly CloseReason[] = ["imperative-action", "none"]

test("Cancel of a form with no change closes at once", () => {
  assert.equal(cancelStep(false, "idle"), "close")
  assert.equal(cancelStep(false, "armed"), "close")
})

test("the first Cancel of an edited form arms it, and the second discards", () => {
  const first = cancelStep(true, "idle")
  assert.equal(first, "arm")
  assert.equal(stateAfter(first), "armed")
  const second = cancelStep(true, stateAfter(first))
  assert.equal(second, "discard")
  assert.equal(stateAfter(second), "idle")
})

test("the focus that moves to another control disarms Cancel, and a focus that goes nowhere does not", () => {
  assert.equal(afterBlur("armed", true), "idle")
  assert.equal(afterBlur("armed", false), "armed")
  assert.equal(afterBlur("idle", false), "idle")
})

test("a Cancel that goes leaves the next Cancel unarmed, also where no blur ended the arm", () => {
  // Escape arms Cancel in a review. A click on "Back" in Safari focuses no
  // control, so the blur keeps the arm, and the form shows a new Cancel.
  const armed = stateAfter(closeStep("escape-key", true, "idle"))
  assert.equal(afterBlur(armed, false), "armed")
  assert.equal(afterGone(), "idle")
  assert.equal(cancelWord(afterGone(), "cancel"), "feedback.cancel")
})

test("each other way to close by the user arms an edited form, and a second one discards", () => {
  for (const reason of BY_USER) {
    assert.equal(closeStep(reason, true, "idle"), "arm", reason)
    assert.equal(closeStep(reason, true, "armed"), "discard", reason)
  }
})

test("each way to close a form with no change closes at once", () => {
  for (const reason of [...BY_USER, ...BY_CODE]) {
    assert.equal(closeStep(reason, false, "idle"), "close", reason)
  }
})

test("a close by code closes, also an edited form", () => {
  for (const reason of BY_CODE) {
    assert.equal(closeStep(reason, true, "idle"), "close", reason)
    assert.equal(closeStep(reason, true, "armed"), "close", reason)
  }
})

test("each close by the user drops the pending action of the form, and a close by code does not", () => {
  for (const reason of BY_USER) assert.equal(closeByUser(reason), true, reason)
  for (const reason of BY_CODE) assert.equal(closeByUser(reason), false, reason)
})

test("the drawer tries to hold a close only to arm Cancel or while the form sends", () => {
  assert.equal(holds("arm"), true)
  assert.equal(holds("hold"), true)
  assert.equal(holds("close"), false)
  assert.equal(holds("discard"), false)
})

test("a view gives a back only with onBack, and backLoses alone changes nothing", () => {
  assert.equal(backOf(false), "none")
  assert.equal(backOf(false, true), "none")
  assert.equal(backOf(true), "back")
  assert.equal(backOf(true, false), "back")
  assert.equal(backOf(true, true), "backLoses")
})

test("without onBack, each step of Cancel and of a close stays as a form drawer closes", () => {
  for (const edited of [true, false]) {
    for (const state of ["idle", "armed"] as const) {
      for (const sending of [true, false]) {
        assert.equal(cancelStep(edited, state, sending, "none"), cancelStep(edited, state, sending))
        for (const reason of [...BY_USER, ...BY_CODE]) {
          const step = closeStep(reason, edited, state, sending, "none")
          assert.equal(step, closeStep(reason, edited, state, sending), reason)
          assert.notEqual(step, "back", reason)
        }
      }
    }
  }
})

test("with onBack, Cancel and each close by the user go back and hold the drawer, with and without an edit", () => {
  for (const edited of [true, false]) {
    for (const state of ["idle", "armed"] as const) {
      assert.equal(cancelStep(edited, state, false, "back"), "back")
      for (const reason of BY_USER) assert.equal(closeStep(reason, edited, state, false, "back"), "back", reason)
    }
  }
  assert.equal(holds("back"), true)
  assert.equal(closeAction("back", true), "back")
  assert.equal(stateAfter("back"), "idle")
})

test("with onBack and backLoses, a view with no change goes back at once", () => {
  for (const state of ["idle", "armed"] as const) {
    assert.equal(cancelStep(false, state, false, "backLoses"), "back")
    for (const reason of BY_USER) assert.equal(closeStep(reason, false, state, false, "backLoses"), "back", reason)
  }
})

test("with onBack and backLoses, the first close of an edited view arms, and the second goes back, never discards", () => {
  const first = cancelStep(true, "idle", false, "backLoses")
  assert.equal(first, "arm")
  assert.equal(cancelStep(true, stateAfter(first), false, "backLoses"), "back")
  for (const reason of BY_USER) {
    const armed = closeStep(reason, true, "idle", false, "backLoses")
    assert.equal(armed, "arm", reason)
    assert.equal(closeAction(armed, true), "arm", reason)
    const second = closeStep(reason, true, stateAfter(armed), false, "backLoses")
    assert.equal(second, "back", reason)
    assert.equal(closeAction(second, true), "back", reason)
  }
})

test("in a view with a back, a close by code closes, and a form that sends holds", () => {
  const backs: readonly Back[] = ["back", "backLoses"]
  for (const back of backs) {
    for (const edited of [true, false]) {
      for (const reason of BY_CODE) {
        assert.equal(closeStep(reason, edited, "idle", false, back), "close", `${back} ${reason}`)
        assert.equal(closeStep(reason, edited, "armed", true, back), "close", `${back} ${reason}`)
      }
      assert.equal(cancelStep(edited, "idle", true, back), "hold", back)
      assert.equal(cancelStep(edited, "armed", true, back), "hold", back)
      for (const reason of BY_USER) assert.equal(closeStep(reason, edited, "idle", true, back), "hold", reason)
    }
  }
})

test("the back gesture of Android cannot be held, so a back closes the drawer", () => {
  assert.equal(closeAction("back", false), "close")
})

test("a held close arms Cancel, or keeps a form that sends as it is", () => {
  assert.equal(closeAction("arm", true), "arm")
  assert.equal(closeAction("hold", true), "stay")
})

test("a close that the drawer could not hold closes the form, also while the form sends", () => {
  assert.equal(closeAction("arm", false), "close")
  assert.equal(closeAction("hold", false), "close")
})

test("a close with no change and a second, confirming close close the form", () => {
  for (const held of [true, false]) {
    assert.equal(closeAction("close", held), "close")
    assert.equal(closeAction("discard", held), "close")
  }
})

test("the drawer keeps the last item while it closes", () => {
  const add = { kind: "add" }
  const opened = nextShown(null, add)
  assert.deepEqual(opened, { item: add, opens: 1 })
  assert.equal(nextShown(opened, null), opened)
  assert.equal(nextShown(opened, add), opened)
})

test("each open starts a new form, also an open during the slide", () => {
  const first = { kind: "add" }
  const second = { kind: "add" }
  let shown: Shown<{ kind: string }> = nextShown(null, first)
  shown = nextShown(shown, null)
  shown = nextShown(shown, second)
  assert.deepEqual(shown, { item: second, opens: 2 })
})

test("while the form sends, Cancel and each close by the user hold the drawer", () => {
  for (const edited of [true, false]) {
    assert.equal(cancelStep(edited, "idle", true), "hold")
    assert.equal(cancelStep(edited, "armed", true), "hold")
    for (const reason of BY_USER) assert.equal(closeStep(reason, edited, "idle", true), "hold", reason)
  }
})

test("a close by code closes a form that sends, as after a saved outcome", () => {
  for (const reason of BY_CODE) assert.equal(closeStep(reason, true, "idle", true), "close", reason)
})

test("the armed Cancel is the solid destructive button, and keeps the outline with red text in a destructive form", () => {
  assert.equal(cancelLook("idle", false), "outline")
  assert.equal(cancelLook("idle", true), "outline")
  assert.equal(cancelLook("armed", false), "destructive")
  assert.equal(cancelLook("armed", true), "outlineRed")
})

test("Cancel says Back in a review and in a second view, Close over a new token, and the armed word once armed", () => {
  assert.equal(cancelWord("idle", "cancel"), "feedback.cancel")
  assert.equal(cancelWord("idle", "back"), "feedback.back")
  assert.equal(cancelWord("idle", "close"), "feedback.close")
  assert.equal(cancelWord("armed", "cancel"), "feedback.discardChanges")
  assert.equal(cancelWord("armed", "back"), "feedback.discardChanges")
  assert.equal(cancelWord("armed", "close"), "feedback.discardChanges")
})

test("the line beside Cancel shows only once armed, and a view can give its own armed words", () => {
  const own = { word: "x.word", line: "x.line" }
  assert.equal(armedLine("idle"), null)
  assert.equal(armedLine("idle", own), null)
  assert.equal(armedLine("armed"), "feedback.discardAgain")
  assert.equal(armedLine("armed", own), "x.line")
  assert.equal(cancelWord("idle", "close", own), "feedback.close")
  assert.equal(cancelWord("armed", "close", own), "x.word")
  // A second view with backLoses says Back, and its own word once armed.
  assert.equal(cancelWord("idle", "back", own), "feedback.back")
  assert.equal(cancelWord("armed", "back", own), "x.word")
})

test("Done runs only while the drawer is open, not while it slides out", () => {
  assert.equal(takesDone(true), true)
  assert.equal(takesDone(false), false)
})

test("Back of a review closes at once and keeps no armed state, and the review holds while the save sends", () => {
  const idle = reviewFooter(false)
  assert.deepEqual(idle, { edited: false, sending: false })
  assert.equal(cancelStep(idle.edited, "idle", idle.sending), "close")
  for (const reason of BY_USER) assert.equal(closeStep(reason, idle.edited, "idle", idle.sending), "close", reason)
  const sending = reviewFooter(true)
  assert.deepEqual(sending, { edited: false, sending: true })
  assert.equal(cancelStep(sending.edited, "idle", sending.sending), "hold")
  for (const reason of BY_USER) assert.equal(closeStep(reason, sending.edited, "idle", sending.sending), "hold", reason)
})

test("a form of flat inputs is edited only while an input differs from what it opened with", () => {
  const opened = { id: "", where: "url", origin: "https://lists.example/ads.txt", subtree: true }
  assert.equal(inputsEdited(opened, { ...opened }), false)
  assert.equal(inputsEdited(opened, { ...opened, origin: "https://lists.example/other.txt" }), true)
  assert.equal(inputsEdited(opened, { ...opened, subtree: false }), true)
  assert.equal(inputsEdited(opened, { ...opened, where: "path" }), true)
  // An input that the form did not open with counts as empty.
  assert.equal(inputsEdited(opened, { ...opened, note: "" }), false)
  assert.equal(inputsEdited(opened, { ...opened, note: "home" }), true)
  assert.equal(inputsEdited({ ...opened, note: "" }, opened), false)
})
