import assert from "node:assert/strict"
import { test } from "node:test"

import { deviceOf, takesText } from "../../../features/query-log/address.ts"

test("deviceOf trims the text, and an empty field gives any device", () => {
  assert.equal(deviceOf(" 10.0.0.7 "), "10.0.0.7")
  assert.equal(deviceOf("   "), null)
  assert.equal(deviceOf(""), null)
  assert.equal(deviceOf("laptop"), "laptop")
})

// A close of the list puts back the text of the empty value ("input-clear"),
// and Escape gives its own reason. The field keeps the typed text then.
test("the device field takes a typed key and a pick, and keeps its text on a close", () => {
  assert.equal(takesText("input-change"), true)
  assert.equal(takesText("item-press"), true)
  for (const reason of ["input-clear", "none", "escape-key", "focus-out", "list-navigation"]) {
    assert.equal(takesText(reason), false, reason)
  }
})
