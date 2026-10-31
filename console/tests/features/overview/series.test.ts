import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { rangeOf } from "../../../lib/polling/overview-range.ts"
import { axisTicks, hasQueries, hourlySeries, SERIES } from "../../../features/overview/series.ts"
import { withZone } from "../../helpers.ts"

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
    { hour: START, queries: 0, cached: 0, answered: 0, blocked: 0, failed: 0 },
    { hour: START + HOUR_MS, queries: 100, cached: 40, answered: 45, blocked: 10, failed: 5 },
    { hour: START + 2 * HOUR_MS, queries: 0, cached: 0, answered: 0, blocked: 0, failed: 0 },
  ])
})

test("answered is never below 0, and the point keeps the queries of the server", () => {
  // A cached failure counts in two parts, so the four parts can sum past the
  // queries. The tip of the bar gives the queries of the server, as the cards do.
  const hours = [hour(START, { queries: 10, cached: 6, blocked: 2, failed: 4 })]
  const [point] = hourlySeries(hours, START, START)
  assert.deepEqual(point, { hour: START, queries: 10, cached: 6, answered: 0, blocked: 2, failed: 4 })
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

test("the bars stack cached, answered, blocked and failed, each with its words and color", () => {
  assert.deepEqual(SERIES, [
    { key: "cached", label: "overview.series.cached", color: "var(--series-cached)", swatch: "bg-series-cached" },
    {
      key: "answered",
      label: "overview.series.answered",
      color: "var(--series-answered)",
      swatch: "bg-series-answered",
    },
    { key: "blocked", label: "overview.series.blocked", color: "var(--series-blocked)", swatch: "bg-series-blocked" },
    { key: "failed", label: "overview.series.failed", color: "var(--series-failed)", swatch: "bg-series-failed" },
  ])
})

// The swatch of the legend has the color of the bar: each one names the same
// token of app/globals.css.
test("the swatch of each part is the class of its color token", () => {
  for (const series of SERIES) {
    assert.equal(series.color, `var(--series-${series.key})`)
    assert.equal(series.swatch, `bg-series-${series.key}`)
  }
})

test("hasQueries is false for a range of empty hours", () => {
  assert.equal(hasQueries(hourlySeries([], START, START + 2 * HOUR_MS)), false)
  assert.equal(hasQueries([]), false)
})

test("hasQueries is true when one hour has a query of any part", () => {
  assert.equal(
    hasQueries(hourlySeries([hour(START + HOUR_MS, { queries: 1, failed: 1 })], START, START + 2 * HOUR_MS)),
    true,
  )
})

test("axisTicks of 24 hours marks every third hour", () => {
  withZone("UTC", () => {
    const points = hourlySeries([], START + HOUR_MS, START + 24 * HOUR_MS)
    assert.deepEqual(
      axisTicks(points, "24h"),
      [3, 6, 9, 12, 15, 18, 21, 24].map((hours) => START + hours * HOUR_MS),
    )
  })
})

test("axisTicks of 7 and 30 days marks the first hour of each day", () => {
  withZone("UTC", () => {
    const points = hourlySeries([], START - 5 * HOUR_MS, START + 50 * HOUR_MS)
    const days = [START, START + 24 * HOUR_MS, START + 48 * HOUR_MS]
    assert.deepEqual(axisTicks(points, "7d"), days)
    assert.deepEqual(axisTicks(points, "30d"), days)
  })
})

test("axisTicks marks the first hour of each local day under TZ=Asia/Kolkata", () => {
  const old = process.env.TZ
  process.env.TZ = "Asia/Kolkata"
  try {
    // The buckets are UTC hours, so a local day starts at 00:30.
    const ticks = axisTicks(hourlySeries([], START, START + 48 * HOUR_MS), "7d")
    assert.deepEqual(ticks, [Date.UTC(2026, 9, 18, 19), Date.UTC(2026, 9, 19, 19)])
    for (const tick of ticks) assert.equal(new Date(tick).getHours(), 0)
  } finally {
    if (old === undefined) delete process.env.TZ
    else process.env.TZ = old
  }
})
