// One page of the query log, and the rule of the poll (ADR-053).
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Queries, Query } from "../../../lib/api/queries.ts"
import { type LogFilters, parseFilters } from "../../../lib/polling/log-filters.ts"
import { applyCount, firstLog, type LogPage, pageParts, pollPlan } from "../../../features/query-log/log.ts"

const NOW = 1_760_000_000_000

function row(at: number, name: string): Query {
  return {
    at,
    id: 1,
    kind: "query",
    name,
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1000,
    source: "cache",
    policy: "applied",
    extended_errors: [],
  }
}

function answer(rows: Query[], parts: Partial<Queries> = {}): Queries {
  return {
    rows,
    dropped_in_range: 0,
    after: "a1",
    caught_up: true,
    limit: 100,
    sort: "time",
    order: "desc",
    unreadable: 0,
    ...parts,
  }
}

const NEWEST_FIRST: LogFilters = parseFilters({})
const SLOWEST: LogFilters = { ...NEWEST_FIRST, sort: "duration" }

function page(parts: Partial<LogPage> = {}): LogPage {
  return { rows: [row(NOW, "a")], before: null, dropped: 0, fresh: { after: "a1", count: 0, more: false }, ...parts }
}

test("a page keeps its rows, its before, the dropped count, and starts the count at its after", () => {
  const first = firstLog(answer([row(NOW, "a")], { before: "b1", after: "a7", dropped_in_range: 120 }))
  assert.deepEqual(
    first.rows.map((each) => each.name),
    ["a"],
  )
  assert.equal(first.before, "b1")
  assert.equal(first.dropped, 120)
  assert.deepEqual(first.fresh, { after: "a7", count: 0, more: false })
  assert.equal(firstLog(answer([])).before, null)
})

test("a page with no row says why: nothing in the range, a next page, or the end", () => {
  assert.equal(pageParts(page(), true), "rows")
  assert.equal(pageParts(page({ rows: [] }), true), "empty")
  assert.equal(pageParts(page({ rows: [], before: "b1" }), true), "next")
  assert.equal(pageParts(page({ rows: [], before: "b1" }), false), "next")
  assert.equal(pageParts(page({ rows: [] }), false), "end")
})

test("the poll reads the newest page before its first read, and at its top newest first", () => {
  const top = { newest: true, atTop: true }
  assert.deepEqual(pollPlan(undefined, NEWEST_FIRST, top, NOW), { kind: "first" })
  assert.deepEqual(pollPlan(page(), NEWEST_FIRST, top, NOW), { kind: "first" })
  assert.deepEqual(pollPlan(page({ fresh: { after: "a1", count: 7, more: true } }), NEWEST_FIRST, top, NOW), {
    kind: "first",
  })
})

test("the poll counts further down, on an older page, and under a sort, so the rows do not move", () => {
  for (const [filters, place] of [
    [NEWEST_FIRST, { newest: true, atTop: false }],
    [NEWEST_FIRST, { newest: false, atTop: true }],
    [SLOWEST, { newest: true, atTop: true }],
  ] as const) {
    assert.equal(pollPlan(page(), filters, place, NOW).kind, "count")
  }
})

test("a count sends the after of the newest page, with the filters and the size", () => {
  const plan = pollPlan(
    page({ fresh: { after: "a9", count: 0, more: false } }),
    SLOWEST,
    { newest: false, atTop: true },
    NOW,
  )
  assert.ok(plan.kind === "count")
  assert.deepEqual(plan.step, {
    query: { from: NOW - 3_600_000, limit: 100, sort: "duration", order: "desc", after: "a9" },
    after: "a9",
  })
})

// A count with no filter of the page would count rows that the page never
// shows.
// NC-P-002: the count with after sends the same part of the name as the pages.
test("a count sends the part of the name, the type and the result of the page", () => {
  const filters: LogFilters = { ...NEWEST_FIRST, name: "ads", type: "A", result: "blocked" }
  const plan = pollPlan(
    page({ fresh: { after: "a4", count: 0, more: false } }),
    filters,
    { newest: false, atTop: true },
    NOW,
  )
  assert.ok(plan.kind === "count")
  assert.deepEqual(plan.step.query, {
    from: NOW - 3_600_000,
    nameContains: "ads",
    types: ["1"],
    sources: ["blocked"],
    limit: 100,
    after: "a4",
  })
})

test("a count adds its rows, and a full count stops the next one", () => {
  const start = page()
  const plan = pollPlan(start, NEWEST_FIRST, { newest: true, atTop: false }, NOW)
  assert.ok(plan.kind === "count")
  const counted = applyCount(start, plan.step, answer([row(NOW + 2, "n"), row(NOW + 1, "m")], { after: "a2" }))
  assert.equal(counted.rows, start.rows)
  assert.deepEqual(counted.fresh, { after: "a2", count: 2, more: false })
  const rows = Array.from({ length: 100 }, (_, index) => row(NOW + 10 + index, `f${index}`))
  const full = applyCount(counted, { ...plan.step, after: "a2" }, answer(rows, { after: "a3", caught_up: false }))
  assert.deepEqual(full.fresh, { after: "a3", count: 102, more: true })
  assert.deepEqual(pollPlan(full, NEWEST_FIRST, { newest: false, atTop: true }, NOW), { kind: "wait" })
})

test("a count that started before a new read of the newest page changes nothing", () => {
  const start = page()
  const plan = pollPlan(start, NEWEST_FIRST, { newest: false, atTop: false }, NOW)
  assert.ok(plan.kind === "count")
  const reread = page({ fresh: { after: "a5", count: 0, more: false } })
  assert.equal(applyCount(reread, plan.step, answer([row(NOW + 1, "n")], { after: "a6" })), reread)
  assert.equal(applyCount(start, plan.step, answer([], { after: "a1" })), start)
})

test("a count with no row and a new after moves after, and keeps the count", () => {
  const start = page({ fresh: { after: "a1", count: 2, more: false } })
  const plan = pollPlan(start, SLOWEST, { newest: true, atTop: false }, NOW)
  assert.ok(plan.kind === "count")
  const moved = applyCount(start, plan.step, answer([], { after: "a2", caught_up: false }))
  assert.deepEqual(moved.fresh, { after: "a2", count: 2, more: false })
})
