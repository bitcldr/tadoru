import assert from "node:assert/strict"
import { test } from "node:test"

import { DAY_MS, floorToUtcHour, HOUR_MS, hoursOrMinutes, SECOND_MS } from "../../lib/hours.ts"

test("a second, an hour and a day are in milliseconds", () => {
  assert.equal(SECOND_MS, 1000)
  assert.equal(HOUR_MS, 3_600_000)
  assert.equal(DAY_MS, 86_400_000)
})

test("floorToUtcHour gives the start of the UTC hour", () => {
  const start = Date.UTC(2026, 9, 18, 21)
  assert.equal(floorToUtcHour(start), start)
  assert.equal(floorToUtcHour(start + 40 * 60_000 + 12_345), start)
  assert.equal(floorToUtcHour(start - 1), start - HOUR_MS)
})

test("hoursOrMinutes gives hours for whole hours and minutes for the rest", () => {
  assert.deepEqual(hoursOrMinutes(480), { unit: "hours", count: 8 })
  assert.deepEqual(hoursOrMinutes(60), { unit: "hours", count: 1 })
  assert.deepEqual(hoursOrMinutes(90), { unit: "minutes", count: 90 })
  assert.deepEqual(hoursOrMinutes(5), { unit: "minutes", count: 5 })
  // A part of a minute rounds up, so 3599 seconds are 60 minutes.
  assert.deepEqual(hoursOrMinutes(3599 / 60), { unit: "minutes", count: 60 })
})
