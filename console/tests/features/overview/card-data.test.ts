import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import type { SourceReport } from "../../../lib/api/blocklists.ts"
import {
  bandParts,
  hourTime,
  latencyCard,
  latencyPanel,
  overviewCards,
  rulesCard,
  slowestTimes,
} from "../../../features/overview/card-data.ts"
import type { LatencyRead } from "../../../features/overview/reads.ts"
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

const BAND = { from_us: 1_330, to_us: 1_780 }

// An answer of GET /api/stats/latency with the ends of the range that the read asked for. The
// range starts at START.
function latency(answer: Partial<LatencyRead>): LatencyRead {
  return {
    from: START,
    to: START + 24 * HOUR_MS,
    answers: 10,
    queries: 10,
    counting: false,
    since: START,
    p50: BAND,
    p95: BAND,
    p99: BAND,
    ...answer,
  }
}

test("the response times of the range are the three bands of the answer", () => {
  const p50 = { from_us: 0, to_us: 100 }
  const p95 = { from_us: 31_600, to_us: 42_200 }
  const p99 = { from_us: 10_000_000 }
  assert.deepEqual(latencyCard(latency({ p50, p95, p99 })), { kind: "figures", p50, p95, p99, note: null })
})

test("a range with no queries is empty", () => {
  const answer = { answers: 0, queries: 0, p50: undefined, p95: undefined, p99: undefined, since: undefined }
  assert.deepEqual(latencyCard(latency(answer)), { kind: "empty" })
})

// Hours that an older build counted keep no bands, so a range of only such
// hours has queries and no times.
test("a range whose hours keep no times has no figures", () => {
  const answer = { answers: 0, queries: 40, p50: undefined, p95: undefined, p99: undefined, since: undefined }
  assert.deepEqual(latencyCard(latency(answer)), { kind: "none" })
})

// The figures start at `since` where the server left hours out (decision 161
// of the maintainer). Where every question is counted, a later `since` is only
// a quiet first hour, and the card does not name it.
test("the card names the hour where the times start only where hours were left out", () => {
  const later = START + 5 * HOUR_MS
  assert.deepEqual(cardNote(latency({ answers: 30, queries: 40, since: later })), { kind: "since", hour: later })
  assert.equal(cardNote(latency({ answers: 40, queries: 40, since: later })), null)
})

// A `since` at the first hour of the range says nothing: the hours that keep
// no times come later, such as an hour that a damaged file holds. The card
// then says that some hours have no times, and names no hour.
test("hours left out after the first hour of the range give the general note", () => {
  assert.deepEqual(cardNote(latency({ answers: 30, queries: 40, since: START })), { kind: "some" })
  assert.deepEqual(cardNote(latency({ answers: 30, queries: 40, since: START - HOUR_MS })), { kind: "some" })
})

// Every range ends now, so an hour is nearly always still being counted.
// The card has no note of it (Zeus, review RC-002).
test("the card has no note of an hour that is still being counted", () => {
  assert.equal(cardNote(latency({ counting: true })), null)
})

function cardNote(read: LatencyRead): unknown {
  const card = latencyCard(read)
  return card.kind === "figures" ? card.note : undefined
}

// A server without the route answers 404, so the card waits for the route in
// the OpenAPI document, and keeps its place with the waiting line (ADR-013).
test("the card waits for a server without the route, and loads while the document loads", () => {
  const read = { data: latency({}), problem: null }
  assert.deepEqual(latencyPanel("waiting", read), { data: { kind: "waiting" }, problem: null })
  assert.deepEqual(latencyPanel("loading", read), { data: null, problem: null })
  assert.deepEqual(latencyPanel("ready", read), { data: latencyCard(latency({})), problem: null })
})

// The query keeps its last answer after a failed read, so the card keeps its times.
test("a failed read of the times gives its problem, with the times of the last read", () => {
  const problem = { type: "about:blank", title: "No log", status: 503 }
  assert.deepEqual(latencyPanel("ready", { data: null, problem }), { data: null, problem })
  assert.deepEqual(latencyPanel("ready", { data: latency({}), problem }), {
    data: latencyCard(latency({})),
    problem,
  })
})

// The card shows the upper edge of each band, which the time is under. The
// edge is rounded up, so the "<" stays true. Each figure has four signs at
// most, so the three figures fit their columns at 1280 px and at 360 px.
test("a band shows its upper edge, rounded up, after a less-than sign", () => {
  const cases: [number, string, string][] = [
    [100, "<0.1", "ms"],
    [133, "<0.2", "ms"],
    [422, "<0.5", "ms"],
    [750, "<0.8", "ms"],
    [1_000, "<1.0", "ms"],
    [1_330, "<1.4", "ms"],
    [4_220, "<4.3", "ms"],
    [7_500, "<7.5", "ms"],
    [10_000, "<10", "ms"],
    [42_200, "<43", "ms"],
    [133_000, "<133", "ms"],
    [750_000, "<750", "ms"],
    [999_500, "<1.0", "s"],
    [1_000_000, "<1.0", "s"],
    [1_330_000, "<1.4", "s"],
    [7_500_000, "<7.5", "s"],
    [9_990_000, "<10", "s"],
    [10_000_000, "<10", "s"],
  ]
  for (const [to_us, value, unit] of cases) {
    assert.deepEqual(bandParts({ from_us: 0, to_us }, "en"), { value, unit }, String(to_us))
  }
})

// The edges of the bands of the server, in microseconds: EDGES_US of
// crates/state/src/telemetry/bands.rs in the server repository.
const EDGES_US = [
  100, 133, 178, 237, 316, 422, 562, 750, 1_000, 1_330, 1_780, 2_370, 3_160, 4_220, 5_620, 7_500, 10_000, 13_300,
  17_800, 23_700, 31_600, 42_200, 56_200, 75_000, 100_000, 133_000, 178_000, 237_000, 316_000, 422_000, 562_000,
  750_000, 1_000_000, 1_330_000, 1_780_000, 2_370_000, 3_160_000, 4_220_000, 5_620_000, 7_500_000, 10_000_000,
]

// Each edge of the server fits a column, and the "<" before it stays true.
test("each upper edge of the server has four signs at most and is not under the edge", () => {
  assert.equal(EDGES_US.length, 41)
  for (const to_us of EDGES_US) {
    const { value, unit } = bandParts({ from_us: 0, to_us }, "en")
    const number = value.slice(1)
    assert.ok(value.startsWith("<"), String(to_us))
    assert.ok(value.length <= 4, `${to_us} gives ${value}`)
    const shown = Number(number) * (unit === "s" ? 1_000_000 : 1_000)
    assert.ok(shown >= to_us, `${to_us} gives ${value} ${unit}`)
  }
})

// The last band has no upper edge: it holds 10 s and more.
test("the last band shows its lower edge after a sign of at least", () => {
  assert.deepEqual(bandParts({ from_us: 10_000_000 }, "en"), { value: "≥10", unit: "s" })
  assert.deepEqual(bandParts({ from_us: 10_000_000, to_us: null }, "en"), { value: "≥10", unit: "s" })
})

test("a band follows the numbers of the language", () => {
  assert.deepEqual(bandParts({ from_us: 1_000, to_us: 1_330 }, "de"), { value: "<1,4", unit: "ms" })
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
