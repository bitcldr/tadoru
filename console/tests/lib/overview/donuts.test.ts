import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { answeredParts, type DonutPart, donutParts } from "../../../lib/overview/donuts.ts"

function tenthsOf(parts: readonly DonutPart[]): number {
  return parts.reduce((sum, part) => sum + Math.round(part.percent * 10), 0)
}

function hour(index: number, counts: Partial<Hour>): Hour {
  return {
    hour: index * 3_600_000,
    queries: 0,
    blocked: 0,
    cached: 0,
    failed: 0,
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
    ...counts,
  }
}

test("donutParts keeps 6 parts or fewer, biggest first", () => {
  const input = [
    { key: "a", count: 10 },
    { key: "b", count: 40 },
    { key: "c", count: 20 },
    { key: "d", count: 5 },
    { key: "e", count: 15 },
    { key: "f", count: 10 },
  ]
  const parts = donutParts(input, 6)
  assert.equal(parts.length, 6)
  assert.deepEqual(
    parts.map((part) => part.key),
    ["b", "c", "e", "a", "f", "d"],
  )
  assert.deepEqual(
    parts.map((part) => part.percent),
    [40, 20, 15, 10, 10, 5],
  )
})

test("donutParts gives the top 5 and Other, 6 in total, for 7 or more parts", () => {
  const input = [70, 10, 60, 20, 50, 30, 40, 5].map((count, index) => ({ key: `k${index}`, count }))
  const parts = donutParts(input, 6)
  assert.equal(parts.length, 6)
  assert.deepEqual(
    parts.map((part) => [part.key, part.count]),
    [
      ["k0", 70],
      ["k2", 60],
      ["k4", 50],
      ["k6", 40],
      ["k5", 30],
      ["overview.donut.other", 35],
    ],
  )
  assert.equal(tenthsOf(parts), 1000)
})

test("donutParts gives 7 parts as the top 5 and Other", () => {
  const input = [7, 6, 5, 4, 3, 2, 1].map((count, index) => ({ key: `k${index}`, count }))
  const parts = donutParts(input, 6)
  assert.equal(parts.length, 6)
  assert.deepEqual(parts.at(-1), { key: "overview.donut.other", count: 3, percent: 10.7 })
})

test("donutParts leaves out a part of 0", () => {
  const parts = donutParts(
    [
      { key: "a", count: 0 },
      { key: "b", count: 3 },
      { key: "c", count: 0 },
    ],
    6,
  )
  assert.deepEqual(parts, [{ key: "b", count: 3, percent: 100 }])
})

test("the parts of 0 do not count toward the limit", () => {
  const input = [5, 4, 3, 2, 1, 1, 0, 0].map((count, index) => ({ key: `k${index}`, count }))
  const parts = donutParts(input, 6)
  assert.equal(parts.length, 6)
  assert.ok(parts.every((part) => part.key !== "overview.donut.other"))
})

test("the percents add up to 100 with one decimal", () => {
  const thirds = donutParts(
    [
      { key: "a", count: 1 },
      { key: "b", count: 1 },
      { key: "c", count: 1 },
    ],
    6,
  )
  assert.equal(tenthsOf(thirds), 1000)
  assert.deepEqual(
    thirds.map((part) => part.percent),
    [33.4, 33.3, 33.3],
  )
  const odd = donutParts(
    [1, 2, 3, 4, 5, 6, 7, 8, 9].map((count, index) => ({ key: `k${index}`, count })),
    6,
  )
  assert.equal(tenthsOf(odd), 1000)
})

test("donutParts gives no parts when all are 0", () => {
  assert.deepEqual(donutParts([], 6), [])
  assert.deepEqual(donutParts([{ key: "a", count: 0 }], 6), [])
})

test("the How answered parts sum the hours by answer", () => {
  const hours = [
    hour(0, { queries: 100, cached: 40, blocked: 10, failed: 0 }),
    // A cached failure counts twice, so answered of this hour is 0.
    hour(1, { queries: 10, cached: 6, blocked: 2, failed: 4 }),
  ]
  const parts = answeredParts(hours)
  assert.deepEqual(
    parts.map((part) => [part.key, part.count]),
    [
      ["overview.series.answered", 50],
      ["overview.series.cached", 46],
      ["overview.series.blocked", 12],
      ["overview.series.failed", 4],
    ],
  )
  assert.equal(tenthsOf(parts), 1000)
})

test("the How answered parts leave out an answer of 0", () => {
  const parts = answeredParts([hour(0, { queries: 8, cached: 8 })])
  assert.deepEqual(parts, [{ key: "overview.series.cached", count: 8, percent: 100 }])
})
