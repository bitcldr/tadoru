import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { answeredDonut, type DonutPart, donutParts, partDetail } from "../../../features/overview/donuts.ts"
import { overviewCards } from "../../../features/overview/card-data.ts"
import { SERIES } from "../../../features/overview/series.ts"
import { english } from "../../helpers.ts"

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
    counting: false,
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
    ...counts,
  }
}

test("donutParts keeps every part, biggest first", () => {
  const input = [
    { key: "a", count: 10 },
    { key: "b", count: 40 },
    { key: "c", count: 20 },
    { key: "d", count: 5 },
    { key: "e", count: 15 },
    { key: "f", count: 10 },
  ]
  const parts = donutParts(input)
  assert.deepEqual(
    parts.map((part) => part.key),
    ["b", "c", "e", "a", "f", "d"],
  )
  assert.deepEqual(
    parts.map((part) => part.percent),
    [40, 20, 15, 10, 10, 5],
  )
})

test("donutParts leaves out a part of 0", () => {
  const parts = donutParts([
    { key: "a", count: 0 },
    { key: "b", count: 3 },
    { key: "c", count: 0 },
  ])
  assert.deepEqual(parts, [{ key: "b", count: 3, percent: 100 }])
})

test("the percents add up to 100 with one decimal", () => {
  const thirds = donutParts([
    { key: "a", count: 1 },
    { key: "b", count: 1 },
    { key: "c", count: 1 },
  ])
  assert.equal(tenthsOf(thirds), 1000)
  assert.deepEqual(
    thirds.map((part) => part.percent),
    [33.4, 33.3, 33.3],
  )
  const odd = donutParts([1, 2, 3, 4, 5, 6, 7, 8, 9].map((count, index) => ({ key: `k${index}`, count })))
  assert.equal(tenthsOf(odd), 1000)
})

test("donutParts gives no parts when all are 0", () => {
  assert.deepEqual(donutParts([]), [])
  assert.deepEqual(donutParts([{ key: "a", count: 0 }]), [])
})

test("the How answered parts sum the hours by answer", () => {
  const hours = [
    hour(0, { queries: 100, cached: 40, blocked: 10, failed: 0 }),
    // A cached failure counts twice, so answered of this hour is 0.
    hour(1, { queries: 10, cached: 6, blocked: 2, failed: 4 }),
  ]
  const { parts } = answeredDonut(hours)
  assert.deepEqual(
    parts.map((part) => [part.key, part.count]),
    [
      ["answered", 50],
      ["cached", 46],
      ["blocked", 12],
      ["failed", 4],
    ],
  )
  assert.equal(tenthsOf(parts), 1000)
})

test("the How answered parts leave out an answer of 0", () => {
  const { parts } = answeredDonut([hour(0, { queries: 8, cached: 8 })])
  assert.deepEqual(parts, [{ key: "cached", count: 8, percent: 100 }])
})

test("partDetail gives the words, the number and the percent of a part", () => {
  const [answered, cached] = answeredDonut([hour(0, { queries: 48_210, cached: 8_678, blocked: 0, failed: 0 })]).parts
  assert.deepEqual(partDetail(answered as DonutPart<"answered">, "en"), {
    key: "answered",
    label: "overview.series.answered",
    meaning: "overview.meaning.answered",
    swatch: "bg-series-answered",
    count: "39,532",
    share: "82.0%",
  })
  assert.equal(partDetail(cached as DonutPart<"cached">, "en").share, "18.0%")
  assert.equal(partDetail(cached as DonutPart<"cached">, "de").count, "8.678")
})

test("each part of How answered has a meaning", () => {
  for (const series of SERIES) {
    const detail = partDetail({ key: series.key, count: 1, percent: 100 }, "en")
    assert.equal(typeof english(detail.meaning), "string", detail.meaning)
    assert.notEqual(detail.meaning, detail.label)
  }
})

test("a part below one tenth of a percent shows <0.1%, never 0.0%", () => {
  const { parts } = answeredDonut([hour(0, { queries: 100_000, failed: 3 })])
  const failed = parts.find((part) => part.key === "failed")
  assert.equal(failed?.percent, 0)
  assert.equal(partDetail(failed as DonutPart<"failed">, "en").share, "<0.1%")
  // One tenth is shown as it is.
  assert.equal(partDetail({ key: "failed", count: 1, percent: 0.1 }, "en").share, "0.1%")
})

test("the hole gives the queries of the server, as the card does", () => {
  assert.equal(answeredDonut([]).total, 0)
  // A cached failure is in two parts: the parts add up to 12, the queries are 10.
  const twice = answeredDonut([hour(0, { queries: 10, cached: 6, blocked: 2, failed: 4 })])
  assert.equal(
    twice.parts.reduce((sum, part) => sum + part.count, 0),
    12,
  )
  assert.equal(twice.total, 10)
  // An hour whose counts pass its queries gives an Answered of 0, not below.
  const clamped = answeredDonut([
    hour(0, { queries: 5, cached: 5, blocked: 3, failed: 2 }),
    hour(1, { queries: 20, cached: 4 }),
  ])
  assert.equal(clamped.parts.find((part) => part.key === "answered")?.count, 16)
  assert.equal(clamped.total, 25)
})

test("the hole gives the same number as the card Queries", () => {
  const hours = [
    hour(0, { queries: 100, cached: 40, blocked: 10, failed: 0 }),
    hour(1, { queries: 10, cached: 6, blocked: 2, failed: 4 }),
    hour(2, { queries: 5, cached: 5, blocked: 3, failed: 2 }),
  ]
  assert.equal(answeredDonut(hours).total, overviewCards(hours).queries)
})
