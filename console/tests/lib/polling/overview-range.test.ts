import assert from "node:assert/strict"
import { test } from "node:test"

import { parseRange, rangeOf } from "../../../lib/polling/overview-range.ts"

const HOUR_MS = 3_600_000
// 2026-10-18 21:40:12.345 UTC. The tests run with TZ=UTC.
const NOW = Date.UTC(2026, 9, 18, 21, 40, 12, 345)
const HOUR_START = Date.UTC(2026, 9, 18, 21, 0, 0)

test("24h, 7d and 30d reach back 23, 167 and 719 whole hours", () => {
  assert.deepEqual(rangeOf("24h", NOW), { from: HOUR_START - 23 * HOUR_MS, to: NOW })
  assert.deepEqual(rangeOf("7d", NOW), { from: HOUR_START - 167 * HOUR_MS, to: NOW })
  assert.deepEqual(rangeOf("30d", NOW), { from: HOUR_START - 719 * HOUR_MS, to: NOW })
})

test("a time on a whole hour stays that hour", () => {
  assert.deepEqual(rangeOf("24h", HOUR_START), { from: HOUR_START - 23 * HOUR_MS, to: HOUR_START })
})

test("parseRange keeps a known range", () => {
  assert.equal(parseRange("24h"), "24h")
  assert.equal(parseRange("7d"), "7d")
  assert.equal(parseRange("30d"), "30d")
})

test("parseRange gives 24h for an unknown or absent range", () => {
  for (const text of ["1h", "", "30D", "all", null, undefined]) {
    assert.equal(parseRange(text), "24h")
  }
})

test("from is a whole UTC hour under TZ=Asia/Kolkata", () => {
  const old = process.env.TZ
  process.env.TZ = "Asia/Kolkata"
  try {
    // The zone is UTC+5:30, so a local start of the hour is 30 minutes off
    // every bucket of the server. The check makes sure the zone took effect.
    assert.equal(new Date(NOW).getTimezoneOffset(), -330)
    for (const range of ["24h", "7d", "30d"] as const) {
      const { from } = rangeOf(range, NOW)
      assert.equal(from % HOUR_MS, 0)
    }
    assert.equal(rangeOf("24h", NOW).from, HOUR_START - 23 * HOUR_MS)
  } finally {
    if (old === undefined) delete process.env.TZ
    else process.env.TZ = old
  }
})
