import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import type { SourceReport } from "../../../lib/api/blocklists.ts"
import { overviewCards, rulesCard, slowestTimes, hourTime } from "../../../features/overview/card-data.ts"
import { withZone } from "../../helpers.ts"

const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)

function hour(index: number, counts: Partial<Hour>): Hour {
  return {
    hour: START + index * HOUR_MS,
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

function source(id: string, rules: number | null): SourceReport {
  const report = { id, origin: `https://lists.example/${id}`, state: rules === null ? "empty" : "ok" }
  return (rules === null ? report : { ...report, serving: { rules } }) as SourceReport
}

const SOURCES = [source("pro", 120_000), source("ads", 30_500), source("broken", null)]

test("the cards sum the queries, the blocked and the cached of the hours", () => {
  const hours = [
    hour(0, { queries: 1000, blocked: 100, cached: 400, failed: 5, p95_us: 12_000 }),
    hour(3, { queries: 3000, blocked: 500, cached: 1600, failed: 10, p95_us: 9_000 }),
  ]
  const cards = overviewCards(hours)
  assert.equal(cards.queries, 4000)
  assert.equal(cards.blocked, 600)
  assert.equal(cards.cached, 2000)
})

test("the rules card sums the rules of each source", () => {
  assert.deepEqual(rulesCard({ data: SOURCES, error: null }), { data: 150_500, problem: null })
})

test("the cards of the hours hold no rules, which have their own read", () => {
  assert.ok(!("rules" in overviewCards([])))
})

test("no hours give zero counts and no slowest answers", () => {
  const cards = overviewCards([])
  assert.equal(cards.queries, 0)
  assert.equal(cards.blocked, 0)
  assert.equal(cards.cached, 0)
  assert.equal(cards.slowest, null)
})

test("response percentiles come from one newest hour, while the worst p95 keeps its own hour", () => {
  const hours = [
    hour(0, { queries: 10, p50_us: 7_000, p95_us: 8_000, p99_us: 90_000 }),
    hour(1, { queries: 10, p50_us: 9_000, p95_us: 41_000, p99_us: 50_000 }),
    hour(2, { queries: 10, p50_us: 2_000, p95_us: 14_000, p99_us: 20_000 }),
  ]
  assert.deepEqual(overviewCards(hours).slowest, {
    p50: 2_000,
    newest: 14_000,
    p99: 20_000,
    newestHour: START + 2 * HOUR_MS,
    worst: 41_000,
    worstHour: START + HOUR_MS,
    hours: 3,
  })
})

// The server sends only the hours with queries, so the newest hour can be
// hours or days before now. The card names the hour that its figure is of.
test("the newest hour is the newest bucket, also when it is days old", () => {
  const hours = [hour(0, { queries: 10, p95_us: 8_000 }), hour(30, { queries: 2, p95_us: 5_000 })]
  const slowest = overviewCards(hours).slowest
  assert.equal(slowest?.newest, 5_000)
  assert.equal(slowest?.newestHour, START + 30 * HOUR_MS)
})

// The figures of the card are of the newest hour, so the card names the
// newest hour above them, and the line of the slowest hour names the slowest one.
test("the lines of the slowest card name the newest hour and the slowest hour apart", () => {
  withZone("UTC", () => {
    const hours = [hour(0, { queries: 10, p95_us: 41_000 }), hour(30, { queries: 2, p95_us: 5_000 })]
    const slowest = overviewCards(hours).slowest
    assert.ok(slowest)
    assert.deepEqual(slowestTimes(slowest, "7d"), {
      newest: "2026-10-19 06:00",
      line: { kind: "other", time: "2026-10-18 00:00" },
    })
    assert.deepEqual(slowestTimes(slowest, "24h"), { newest: "06:00", line: { kind: "other", time: "00:00" } })
  })
})

// Where the newest hour is the slowest, the card names it and its p95 once,
// above the figures. The line then says that the newest hour is the slowest.
test("a range whose newest hour is the slowest names that hour once", () => {
  withZone("UTC", () => {
    const hours = [hour(0, { queries: 10, p95_us: 5_000 }), hour(3, { queries: 2, p95_us: 41_000 })]
    const slowest = overviewCards(hours).slowest
    assert.ok(slowest)
    assert.deepEqual(slowestTimes(slowest, "24h"), { newest: "03:00", line: { kind: "latest" } })
  })
})

// A range with one hour has nothing to compare, so it has no second line.
test("a range of one hour has no line of the slowest hour", () => {
  withZone("UTC", () => {
    const slowest = overviewCards([hour(5, { queries: 3, p95_us: 7_000 })]).slowest
    assert.ok(slowest)
    assert.deepEqual(slowestTimes(slowest, "30d"), { newest: "2026-10-18 05:00", line: null })
  })
})

// The oldest of two equal hours is the slowest, so a newest hour that only
// ties an older one leaves the older one in the line.
test("a newest hour that ties an older slowest hour leaves the older hour in the line", () => {
  withZone("UTC", () => {
    const hours = [hour(1, { queries: 4, p95_us: 9_000 }), hour(2, { queries: 4, p95_us: 9_000 })]
    const slowest = overviewCards(hours).slowest
    assert.ok(slowest)
    assert.deepEqual(slowestTimes(slowest, "24h"), { newest: "02:00", line: { kind: "other", time: "01:00" } })
  })
})

test("the first of two equal worst hours is the worst hour", () => {
  const hours = [hour(0, { p95_us: 9_000 }), hour(1, { p95_us: 9_000 })]
  assert.equal(overviewCards(hours).slowest?.worstHour, START)
})

test("a source that serves nothing adds no rules", () => {
  assert.deepEqual(rulesCard({ data: [source("broken", null)], error: null }), { data: 0, problem: null })
})

test("a 503 of the blocklists gives No blocklists", () => {
  const error = { type: "/problems/no-blocklists", title: "No lists", status: 503 }
  assert.deepEqual(rulesCard({ data: undefined, error }), { data: "none", problem: null })
})

// The server says only that a 503 means that nothing keeps the lists. It
// names no problem type for it, so any 503 gives "No blocklists".
test("a 503 of another type also gives No blocklists", () => {
  const problem = { type: "about:blank", title: "Service Unavailable", status: 503 }
  assert.deepEqual(rulesCard({ data: SOURCES, error: problem }), { data: "none", problem: null })
})

// The query keeps its last answer after a failed read, so the card keeps its count.
test("another failure of the blocklists gives its problem, with the count of the last read", () => {
  const problem = { type: "console/network", title: "No answer", status: 0 }
  assert.deepEqual(rulesCard({ data: undefined, error: problem }), { data: null, problem })
  assert.deepEqual(rulesCard({ data: SOURCES, error: problem }), { data: 150_500, problem })
})

test("an hour of 24 hours is the time of day, and of a longer range has the date", () => {
  withZone("UTC", () => {
    const hour = Date.UTC(2026, 9, 18, 21)
    assert.equal(hourTime(hour, "24h"), "21:00")
    assert.equal(hourTime(hour, "7d"), "2026-10-18 21:00")
    assert.equal(hourTime(hour, "30d"), "2026-10-18 21:00")
  })
})
