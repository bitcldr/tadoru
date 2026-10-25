import assert from "node:assert/strict"
import { afterEach, mock, test } from "node:test"

import { toast } from "sonner"

import type { Problem } from "../../../lib/api/problem.ts"
import { failed, info, notify, saved, stopped } from "../../../lib/feedback/toast.ts"

// A stub of the i18next function that gives the key.
function t(key: string): string {
  return key
}

const PASS_FAILED: Problem = {
  type: "/problems/pass-failed",
  title: "The pass failed",
  status: 500,
  detail: "the body ends early",
}

afterEach(() => {
  mock.restoreAll()
})

test("saved with no action shows the message alone as a success", () => {
  const success = mock.method(toast, "success", () => 1)
  saved("Changes saved")
  assert.deepEqual(success.mock.calls[0]?.arguments, ["Changes saved"])
})

// The action is a button in the toast, such as "Show in History". The page
// gives the callback, because lib/ cannot use the router.
test("saved with an action passes its label and its callback to Sonner", () => {
  const success = mock.method(toast, "success", () => 1)
  const onClick = () => undefined
  saved("Changes saved as revision 42", { label: "Show in History", onClick })
  assert.deepEqual(success.mock.calls[0]?.arguments, [
    "Changes saved as revision 42",
    { action: { label: "Show in History", onClick } },
  ])
})

test("saved with a second line shows it as the description", () => {
  const success = mock.method(toast, "success", () => 1)
  saved("Changes saved to home.arpa, serial 7", undefined, "1 change was in effect already.")
  assert.deepEqual(success.mock.calls[0]?.arguments, [
    "Changes saved to home.arpa, serial 7",
    { description: "1 change was in effect already." },
  ])
})

test("failed shows the title of the problem with its detail under it", () => {
  const error = mock.method(toast, "error", () => 1)
  failed(PASS_FAILED, t)
  assert.deepEqual(error.mock.calls[0]?.arguments, ["The pass failed", { description: "the body ends early" }])
})

test("stopped shows the message with the detail of the problem under it", () => {
  const error = mock.method(toast, "error", () => 1)
  stopped("2 of 3 lists refreshed", PASS_FAILED, t)
  assert.deepEqual(error.mock.calls[0]?.arguments, ["2 of 3 lists refreshed", { description: "the body ends early" }])
})

// The message says what was done, so the problem needs a line of its own.
// A problem with no detail gives its title there.
test("stopped shows the title of the problem when it has no detail", () => {
  const error = mock.method(toast, "error", () => 1)
  stopped("2 of 3 lists refreshed", { ...PASS_FAILED, detail: undefined }, t)
  assert.deepEqual(error.mock.calls[0]?.arguments, ["2 of 3 lists refreshed", { description: "The pass failed" }])
})

test("info shows the description as a second line", () => {
  const shown = mock.method(toast, "info", () => 1)
  info("tiny serves no rules", "It holds 3 block rules")
  assert.deepEqual(shown.mock.calls[0]?.arguments, ["tiny serves no rules", { description: "It holds 3 block rules" }])
})

test("info with no description, or an empty one, shows the message alone", () => {
  const shown = mock.method(toast, "info", () => 1)
  info("tiny serves no rules")
  info("tiny serves no rules", "")
  assert.deepEqual(shown.mock.calls[0]?.arguments, ["tiny serves no rules", undefined])
  assert.deepEqual(shown.mock.calls[1]?.arguments, ["tiny serves no rules", undefined])
})

test("notify shows each notice in order, with the action of a saved toast", () => {
  const success = mock.method(toast, "success", () => 1)
  const shown = mock.method(toast, "info", () => 1)
  const error = mock.method(toast, "error", () => 1)
  const onClick = () => undefined
  notify(
    [
      { kind: "saved", phrase: { key: "settings.savedAs", values: { revision: 42 } }, revision: 42 },
      { kind: "info", phrase: { key: "settings.stillStored.nameSome", values: {} } },
      { kind: "failed", problem: PASS_FAILED },
      { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    ],
    t,
    (revision) => ({ label: `History ${revision}`, onClick }),
  )
  assert.deepEqual(success.mock.calls[0]?.arguments, ["settings.savedAs", { action: { label: "History 42", onClick } }])
  assert.deepEqual(shown.mock.calls[0]?.arguments, ["settings.stillStored.nameSome", undefined])
  assert.deepEqual(error.mock.calls[0]?.arguments, ["The pass failed", { description: "the body ends early" }])
  assert.deepEqual(error.mock.calls[1]?.arguments, ["zones.thawFirst"])
})
