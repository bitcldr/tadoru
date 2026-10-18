import assert from "node:assert/strict"
import { test } from "node:test"

import { latest } from "../../lib/latest.ts"

test("a check answers true while its call is the newest", () => {
  const calls = latest()
  const first = calls.start()
  assert.equal(first(), true)
})

test("a newer start makes the older check answer false", () => {
  const calls = latest()
  const first = calls.start()
  const second = calls.start()
  assert.equal(first(), false)
  assert.equal(second(), true)
})

test("stop makes every check answer false", () => {
  const calls = latest()
  const first = calls.start()
  calls.stop()
  assert.equal(first(), false)
})

test("two series do not change each other", () => {
  const one = latest()
  const two = latest()
  const check = one.start()
  two.start()
  assert.equal(check(), true)
})
