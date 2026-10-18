import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import type { Hour } from "../../../lib/api/stats.ts"
import type { SourceReport } from "../../../lib/api/blocklists.ts"
import { overviewCards, rulesCard } from "../../../lib/overview/cards.ts"

const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)

function hour(index: number, counts: Partial<Hour>): Hour {
  return {
    hour: START + index * HOUR_MS,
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

function source(id: string, rules: number | null): SourceReport {
  const report = { id, origin: `https://lists.example/${id}`, state: rules === null ? "empty" : "ok" }
  return (rules === null ? report : { ...report, serving: { rules } }) as SourceReport
}

const SOURCES: Result<SourceReport[]> = {
  ok: true,
  data: [source("pro", 120_000), source("ads", 30_500), source("broken", null)],
  etag: undefined,
}

test("the cards sum the hours and give the shares of the queries", () => {
  const hours = [
    hour(0, { queries: 1000, blocked: 100, cached: 400, failed: 5, p95_us: 12_000 }),
    hour(3, { queries: 3000, blocked: 500, cached: 1600, failed: 10, p95_us: 9_000 }),
  ]
  const cards = overviewCards(hours)
  assert.equal(cards.queries, 4000)
  assert.deepEqual(cards.blocked, { count: 600, share: 0.15 })
  assert.deepEqual(cards.cached, { count: 2000, share: 0.5 })
})

test("the rules card sums the rules of each source", () => {
  assert.deepEqual(rulesCard(SOURCES), { kind: "ready", rules: 150_500 })
})

test("the cards of the hours hold no rules, which have their own read", () => {
  assert.ok(!("rules" in overviewCards([])))
})

test("no hours give zero counts, zero shares and no slowest answers", () => {
  const cards = overviewCards([])
  assert.equal(cards.queries, 0)
  assert.deepEqual(cards.blocked, { count: 0, share: 0 })
  assert.deepEqual(cards.cached, { count: 0, share: 0 })
  assert.equal(cards.slowest, null)
})

test("hours with zero queries give zero shares", () => {
  const cards = overviewCards([hour(0, {}), hour(1, {})])
  assert.equal(cards.queries, 0)
  assert.deepEqual(cards.blocked, { count: 0, share: 0 })
  assert.deepEqual(cards.cached, { count: 0, share: 0 })
})

test("slowest answers give the p95 of the newest hour and the worst hour", () => {
  const hours = [
    hour(0, { queries: 10, p95_us: 8_000 }),
    hour(1, { queries: 10, p95_us: 41_000 }),
    hour(2, { queries: 10, p95_us: 14_000 }),
  ]
  assert.deepEqual(overviewCards(hours).slowest, {
    newest: 14_000,
    worst: 41_000,
    worstHour: START + HOUR_MS,
  })
})

test("the first of two equal worst hours is the worst hour", () => {
  const hours = [hour(0, { p95_us: 9_000 }), hour(1, { p95_us: 9_000 })]
  assert.equal(overviewCards(hours).slowest?.worstHour, START)
})

test("a source that serves nothing adds no rules", () => {
  const sources: Result<SourceReport[]> = { ok: true, data: [source("broken", null)], etag: undefined }
  assert.deepEqual(rulesCard(sources), { kind: "ready", rules: 0 })
})

test("a 503 of the blocklists gives No blocklists", () => {
  const sources: Result<SourceReport[]> = {
    ok: false,
    problem: { type: "/problems/no-blocklists", title: "No lists", status: 503 },
  }
  assert.deepEqual(rulesCard(sources), { kind: "none", key: "overview.cards.noLists" })
})

test("another failure of the blocklists gives its problem", () => {
  const problem = { type: "console/network", title: "No answer", status: 0 }
  assert.deepEqual(rulesCard({ ok: false, problem }), { kind: "failed", problem })
})
