import assert from "node:assert/strict"
import { test } from "node:test"

import { rollOf } from "../../../lib/polling/roll.ts"

test("the first value and the same value again stay still", () => {
  assert.deepEqual(rollOf(null, "12,481"), { kind: "still" })
  assert.deepEqual(rollOf("12,481", "12,481"), { kind: "still" })
})

test("a higher count rolls up the changed digits alone", () => {
  assert.deepEqual(rollOf("12,481", "12,493"), { kind: "roll", up: true, places: [4, 5] })
})

test("a lower count rolls down the changed digits alone", () => {
  assert.deepEqual(rollOf("12,493", "12,481"), { kind: "roll", up: false, places: [4, 5] })
})

test("the first changed digit from the left gives the direction", () => {
  // 19 -> 20: the tens go up and the units go down, and the value went up.
  assert.deepEqual(rollOf("19", "20"), { kind: "roll", up: true, places: [0, 1] })
  assert.deepEqual(rollOf("20", "19"), { kind: "roll", up: false, places: [0, 1] })
})

test("a time of day rolls its seconds", () => {
  assert.deepEqual(rollOf("14:32:05", "14:32:20"), { kind: "roll", up: true, places: [6, 7] })
})

test("a share keeps its point and its percent sign", () => {
  assert.deepEqual(rollOf("12.5%", "12.7%"), { kind: "roll", up: true, places: [3] })
})

test("a new length swaps with no roll", () => {
  assert.deepEqual(rollOf("999", "1,000"), { kind: "swap" })
  assert.deepEqual(rollOf("9.9%", "10.0%"), { kind: "swap" })
  assert.deepEqual(rollOf("1,000", "999"), { kind: "swap" })
})

test("a new character that is not a digit swaps with no roll", () => {
  // The same length, but the separator moved, or the edge of a band changed.
  assert.deepEqual(rollOf("1,234", "12345"), { kind: "swap" })
  assert.deepEqual(rollOf("<12", "≥12"), { kind: "swap" })
  assert.deepEqual(rollOf("<1.2", "<12."), { kind: "swap" })
})

test("a figure that gives its order rolls up when its value and its text rose", () => {
  assert.deepEqual(rollOf("14:32:05", "14:32:20", true), { kind: "roll", up: true, places: [6, 7] })
})

test("a clock that passes midnight swaps, because its text went down", () => {
  assert.deepEqual(rollOf("23:59:55", "00:00:10", true), { kind: "swap" })
})

test("a clock that moved back swaps, though its text could roll down", () => {
  assert.deepEqual(rollOf("14:32:20", "14:32:05", false), { kind: "swap" })
})
