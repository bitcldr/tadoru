import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { rangeOf } from "../../../lib/overview/range.ts"
import { hourlySeries } from "../../../lib/overview/series.ts"

const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)

function hour(at: number, counts: Partial<Hour>): Hour {
  return { hour: at, queries: 0, blocked: 0, cached: 0, failed: 0, p50_us: 0, p95_us: 0, p99_us: 0, ...counts }
}

test("the series has one point per hour from `from` to `to`", () => {
  const points = hourlySeries([], START, START + 3 * HOUR_MS + 1234)
  assert.deepEqual(
    points.map((point) => point.hour),
    [START, START + HOUR_MS, START + 2 * HOUR_MS, START + 3 * HOUR_MS],
  )
})

test("an hour without a bucket gives zeros", () => {
  const hours = [hour(START + HOUR_MS, { queries: 100, cached: 40, blocked: 10, failed: 5 })]
  const points = hourlySeries(hours, START, START + 2 * HOUR_MS)
  assert.deepEqual(points, [
    { hour: START, cached: 0, answered: 0, blocked: 0, failed: 0 },
    { hour: START + HOUR_MS, cached: 40, answered: 45, blocked: 10, failed: 5 },
    { hour: START + 2 * HOUR_MS, cached: 0, answered: 0, blocked: 0, failed: 0 },
  ])
})

test("answered is never below 0", () => {
  // A cached failure counts in two parts, so the four parts can sum past the
  // queries.
  const hours = [hour(START, { queries: 10, cached: 6, blocked: 2, failed: 4 })]
  const [point] = hourlySeries(hours, START, START)
  assert.deepEqual(point, { hour: START, cached: 6, answered: 0, blocked: 2, failed: 4 })
})

test("a bucket outside the range is left out", () => {
  const hours = [hour(START - HOUR_MS, { queries: 9 }), hour(START + 5 * HOUR_MS, { queries: 9 })]
  const points = hourlySeries(hours, START, START + HOUR_MS)
  assert.equal(points.length, 2)
  assert.ok(points.every((point) => point.answered === 0))
})

test("a `to` before `from` gives no points", () => {
  assert.deepEqual(hourlySeries([], START, START - 1), [])
})

test("each bucket meets its point under TZ=Asia/Kolkata", () => {
  const old = process.env.TZ
  process.env.TZ = "Asia/Kolkata"
  try {
    const now = Date.UTC(2026, 9, 18, 21, 40, 12, 345)
    assert.equal(new Date(now).getTimezoneOffset(), -330)
    const { from, to } = rangeOf("24h", now)
    // The server keys each bucket by the start of a UTC hour.
    const hours = Array.from({ length: 24 }, (_, index) =>
      hour(Date.UTC(2026, 9, 17, 22 + index, 0, 0), { queries: index + 1 }),
    )
    const points = hourlySeries(hours, from, to)
    assert.equal(points.length, 24)
    points.forEach((point, index) => {
      assert.equal(point.hour, hours[index]?.hour)
      assert.equal(point.answered, index + 1)
    })
  } finally {
    if (old === undefined) delete process.env.TZ
    else process.env.TZ = old
  }
})
