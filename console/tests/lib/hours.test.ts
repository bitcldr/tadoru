import assert from "node:assert/strict"
import { test } from "node:test"

import { DAY_MS, floorToUtcHour, HOUR_MS } from "../../lib/hours.ts"

test("an hour and a day are in milliseconds", () => {
  assert.equal(HOUR_MS, 3_600_000)
  assert.equal(DAY_MS, 86_400_000)
})

test("floorToUtcHour gives the start of the UTC hour", () => {
  const start = Date.UTC(2026, 9, 18, 21)
  assert.equal(floorToUtcHour(start), start)
  assert.equal(floorToUtcHour(start + 40 * 60_000 + 12_345), start)
  assert.equal(floorToUtcHour(start - 1), start - HOUR_MS)
})
