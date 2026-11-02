import assert from "node:assert/strict"
import { test } from "node:test"

import {
  afterBlur,
  afterHold,
  cancelStep,
  closeByUser,
  type CloseReason,
  closeStep,
  nextShown,
  type Shown,
  stateAfter,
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

test("a close that the drawer could not hold closes the form", () => {
  assert.equal(afterHold(true), "arm")
  assert.equal(afterHold(false), "close")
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
