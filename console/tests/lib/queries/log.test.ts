import assert from "node:assert/strict"
import { test } from "node:test"

import type { Queries, Query } from "../../../lib/api/queries.ts"
import {
  applyNewer,
  applyOlder,
  firstLog,
  type LogState,
  newerQuery,
  newestRow,
  olderQuery,
} from "../../../lib/queries/log.ts"
import { PAGE_SIZE } from "../../../lib/queries/paging.ts"

const NOW = 1_760_000_000_000

function row(at: number, name: string): Query {
  return {
    at,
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

function names(rows: readonly Query[]): string[] {
  return rows.map((each) => each.name ?? "")
}

function answer(rows: Query[], dropped = 0): Queries {
  return { rows, dropped_in_range: dropped }
}

// A full page of rows, one per millisecond, newest first, from `newest` down.
function fullPage(newest: number): Query[] {
  return Array.from({ length: PAGE_SIZE }, (_, index) => row(newest - index, `r${newest - index}`))
}

function log(parts: Partial<LogState> = {}): LogState {
  return { rows: [], pending: [], full: false, dropped: 0, complete: false, ...parts }
}

const ANY_HOUR = { range: "1h", device: null } as const

test("the first page gives the rows, the dropped count, and whether older rows exist", () => {
  const short = firstLog(answer([row(NOW, "a"), row(NOW - 1, "b")], 120))
  assert.deepEqual(names(short.rows), ["a", "b"])
  assert.deepEqual(short.pending, [])
  assert.equal(short.full, false)
  assert.equal(short.dropped, 120)
  assert.equal(short.complete, true)
  assert.equal(firstLog(answer(fullPage(NOW))).complete, false)
})

test("the newest row is the newest pending row, or the top row", () => {
  const top = row(NOW, "top")
  const waiting = row(NOW + 5, "waiting")
  assert.equal(newestRow(log({ rows: [top] })), top)
  assert.equal(newestRow(log({ rows: [top], pending: [waiting] })), waiting)
  assert.equal(newestRow(log()), undefined)
})

test("the poll reads from the newest row, with the device, and no to", () => {
  const top = row(NOW, "a")
  const step = newerQuery(log({ rows: [top, row(NOW - 1, "b")] }), { range: "1h", device: "fd00::1" }, NOW + 9)
  assert.ok(step)
  assert.deepEqual(step.query, { from: NOW, device: "fd00::1", limit: PAGE_SIZE })
  assert.deepEqual(step.read, { from: NOW, skip: 1 })
  assert.equal(step.newest, top)
})

test("the poll starts after the pending rows", () => {
  const waiting = row(NOW + 5, "waiting")
  const step = newerQuery(log({ rows: [row(NOW, "a")], pending: [waiting] }), ANY_HOUR, NOW + 9)
  assert.equal(step?.query.from, NOW + 5)
  assert.equal(step?.newest, waiting)
})

test("an empty table has no poll for newer rows, so the page reads the first page", () => {
  assert.equal(newerQuery(log(), ANY_HOUR, NOW), null)
})

test("a poll at the top puts the new rows on top, and skips the known ones", () => {
  const state = log({ rows: [row(NOW, "a"), row(NOW - 1, "b")], dropped: 3, complete: true })
  const step = newerQuery(state, ANY_HOUR, NOW + 9)
  assert.ok(step)
  const next = applyNewer(state, step, answer([row(NOW + 2, "new"), row(NOW, "a")]), true)
  assert.deepEqual(names(next.rows), ["new", "a", "b"])
  assert.equal(next.dropped, 3)
  assert.equal(next.complete, true)
})

test("a poll further down holds the new rows in pending, and the rows stay", () => {
  const state = log({ rows: [row(NOW, "a")] })
  const step = newerQuery(state, ANY_HOUR, NOW + 9)
  assert.ok(step)
  const next = applyNewer(state, step, answer([row(NOW + 2, "new"), row(NOW, "a")]), false)
  assert.equal(next.rows, state.rows)
  assert.deepEqual(names(next.pending), ["new"])
})

test("a full poll at the top becomes the new first page, with older rows to load", () => {
  const state = log({ rows: [row(NOW - 5000, "old")], complete: true })
  const step = newerQuery(state, ANY_HOUR, NOW + 9)
  assert.ok(step)
  const next = applyNewer(state, step, answer(fullPage(NOW)), true)
  assert.equal(next.rows.length, PAGE_SIZE)
  assert.equal(next.full, false)
  assert.equal(next.complete, false)
})

test("a full poll further down marks the table full", () => {
  const state = log({ rows: [row(NOW - 5000, "old")], complete: true })
  const step = newerQuery(state, ANY_HOUR, NOW + 9)
  assert.ok(step)
  const next = applyNewer(state, step, answer(fullPage(NOW)), false)
  assert.equal(next.full, true)
  assert.equal(next.rows, state.rows)
  assert.equal(next.complete, true)
})

test("a poll that was read for other rows changes nothing", () => {
  const state = log({ rows: [row(NOW, "a")] })
  const step = newerQuery(state, ANY_HOUR, NOW + 9)
  assert.ok(step)
  const shown = log({ rows: [row(NOW + 1, "shown"), row(NOW, "a")] })
  assert.equal(applyNewer(shown, step, answer([row(NOW + 2, "new")]), true), shown)
})

test("the older read keeps the oldest millisecond inside the range", () => {
  const oldest = row(NOW - 1, "b")
  const step = olderQuery(log({ rows: [row(NOW, "a"), oldest] }), { range: "1h", device: "10.0.0.2" }, NOW)
  assert.ok(step)
  assert.deepEqual(step.query, { from: NOW - 3_600_000, device: "10.0.0.2", limit: PAGE_SIZE, to: NOW - 1 })
  assert.deepEqual(step.read, { to: NOW - 1, skip: 1 })
  assert.equal(step.oldest, oldest)
})

test("no older read once the range starts after the oldest row", () => {
  const state = log({ rows: [row(NOW - 3_600_001, "a")] })
  assert.equal(olderQuery(state, ANY_HOUR, NOW), null)
  assert.ok(olderQuery(state, { range: "all", device: null }, NOW))
  assert.equal(olderQuery(log(), ANY_HOUR, NOW), null)
})

test("older rows go below, without the known rows of the oldest millisecond", () => {
  const state = log({ rows: [row(NOW, "a"), row(NOW - 1, "b")], pending: [row(NOW + 1, "p")] })
  const step = olderQuery(state, ANY_HOUR, NOW)
  assert.ok(step)
  const next = applyOlder(state, step, answer([row(NOW - 1, "b"), row(NOW - 1, "c"), row(NOW - 2, "d")]))
  assert.deepEqual(names(next.rows), ["a", "b", "c", "d"])
  assert.deepEqual(names(next.pending), ["p"])
  assert.equal(next.complete, true)
})

test("a full older page leaves more rows to load", () => {
  const state = log({ rows: [row(NOW + PAGE_SIZE, "a")] })
  const step = olderQuery(state, { range: "all", device: null }, NOW)
  assert.ok(step)
  const next = applyOlder(state, step, answer(fullPage(NOW + PAGE_SIZE - 1)))
  assert.equal(next.rows.length, PAGE_SIZE + 1)
  assert.equal(next.complete, false)
})

test("an older page that was read for other rows changes nothing", () => {
  const state = log({ rows: [row(NOW, "a")] })
  const step = olderQuery(state, ANY_HOUR, NOW)
  assert.ok(step)
  const loaded = log({ rows: [row(NOW, "a"), row(NOW - 1, "b")] })
  assert.equal(applyOlder(loaded, step, answer([row(NOW - 2, "c")])), loaded)
})
