import assert from "node:assert/strict"
import { test } from "node:test"

import type { Queries, Query } from "../../../lib/api/queries.ts"
import {
  applyNewer,
  applyOlder,
  applyPoll,
  firstLog,
  type LogState,
  newerQuery,
  newestRow,
  olderQuery,
  pollPlan,
} from "../../../features/query-log/log.ts"
import { PAGE_SIZE } from "../../../features/query-log/paging.ts"
import { EMPTY_PANEL } from "../../../lib/polling/panel.ts"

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
  assert.equal(step.start, NOW + 9 - 3_600_000)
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
  const page = fullPage(NOW)
  const next = applyNewer(state, step, answer(page), true)
  assert.deepEqual(names(next.rows), names(page))
  assert.equal(next.full, false)
  assert.equal(next.complete, false)
})

// The server sends the known rows of the millisecond `from` last. takeNewer
// leaves them out, so the new first page is short of them, and "Load older
// queries" brings them back.
test("a full poll that ends with the known rows of its millisecond leaves them to the older read", () => {
  const known = row(NOW - 2000, "known")
  const state = log({ rows: [known], complete: true })
  const step = newerQuery(state, { range: "all", device: null }, NOW + 9)
  assert.ok(step)
  const page = [...fullPage(NOW).slice(0, PAGE_SIZE - 1), known]
  const next = applyNewer(state, step, answer(page), true)
  assert.deepEqual(names(next.rows), names(page.slice(0, PAGE_SIZE - 1)))
  assert.equal(next.complete, false)
  const older = olderQuery(next, { range: "all", device: null }, NOW + 9)
  assert.ok(older)
  const filled = applyOlder(next, older, answer([row(NOW - PAGE_SIZE + 2, "r" + String(NOW - PAGE_SIZE + 2)), known]))
  assert.equal(filled.rows.at(-1), known)
})

test("a poll at the top drops the rows that the range no longer holds", () => {
  const state = log({ rows: [row(NOW, "a"), row(NOW - 3_000_000, "b"), row(NOW - 3_500_000, "c")] })
  const later = NOW + 200_000
  const step = newerQuery(state, ANY_HOUR, later)
  assert.ok(step)
  const next = applyNewer(state, step, answer([row(NOW + 100_000, "new")]), true)
  assert.deepEqual(names(next.rows), ["new", "a", "b"])
})

test("a poll further down keeps the old rows under the reader", () => {
  const state = log({ rows: [row(NOW, "a"), row(NOW - 3_500_000, "c")] })
  const step = newerQuery(state, ANY_HOUR, NOW + 200_000)
  assert.ok(step)
  const next = applyNewer(state, step, answer([row(NOW + 100_000, "new")]), false)
  assert.deepEqual(names(next.rows), ["a", "c"])
})

test("the range all drops no row", () => {
  const state = log({ rows: [row(NOW, "a"), row(1, "first")] })
  const step = newerQuery(state, { range: "all", device: null }, NOW + 9)
  assert.ok(step)
  assert.equal(step.start, null)
  const next = applyNewer(state, step, answer([row(NOW + 1, "new")]), true)
  assert.deepEqual(names(next.rows), ["new", "a", "first"])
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

test("the older read still runs when the range starts at the oldest row", () => {
  const state = log({ rows: [row(NOW - 3_600_000, "a")] })
  const step = olderQuery(state, ANY_HOUR, NOW)
  assert.ok(step)
  assert.equal(step.query.from, step.read.to)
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

test("the poll reads the first page before any row", () => {
  assert.deepEqual(pollPlan(null, ANY_HOUR, NOW), {
    kind: "first",
    query: { from: NOW - 3_600_000, limit: PAGE_SIZE },
  })
  assert.equal(pollPlan(log(), ANY_HOUR, NOW).kind, "first")
})

test("the poll reads newer rows after the newest row", () => {
  const plan = pollPlan(log({ rows: [row(NOW, "a")] }), ANY_HOUR, NOW + 9)
  assert.equal(plan.kind, "newer")
})

// A full poll further down left a gap. Another poll would read the same full
// page every interval, so the poll waits for "Show the newest".
test("the poll reads nothing while the table is full", () => {
  assert.deepEqual(pollPlan(log({ rows: [row(NOW, "a")], full: true }), ANY_HOUR, NOW + 9), { kind: "wait" })
})

test("applyPoll fills a first page, and keeps the rows on a failure", () => {
  const first = pollPlan(null, ANY_HOUR, NOW)
  assert.ok(first.kind !== "wait")
  const filled = applyPoll(EMPTY_PANEL, first, { ok: true, data: answer([row(NOW, "a")]) }, true)
  assert.deepEqual(names(filled.data?.rows ?? []), ["a"])
  assert.equal(filled.problem, null)
  const problem = { type: "console/network", title: "No answer", status: 0 }
  const kept = applyPoll(filled, first, { ok: false, problem }, true)
  assert.equal(kept.data, filled.data)
  assert.equal(kept.problem, problem)
})

test("applyPoll merges newer rows", () => {
  const panel = { data: log({ rows: [row(NOW, "a")] }), problem: null }
  const plan = pollPlan(panel.data, ANY_HOUR, NOW + 9)
  assert.ok(plan.kind !== "wait")
  const next = applyPoll(panel, plan, { ok: true, data: answer([row(NOW + 1, "new"), row(NOW, "a")]) }, true)
  assert.deepEqual(names(next.data?.rows ?? []), ["new", "a"])
})

test("applyPoll of newer rows to a panel with no rows yet gives the first page", () => {
  const plan = pollPlan(log({ rows: [row(NOW, "a")] }), ANY_HOUR, NOW + 9)
  assert.ok(plan.kind !== "wait")
  const next = applyPoll(EMPTY_PANEL, plan, { ok: true, data: answer([row(NOW + 1, "new")]) }, true)
  assert.deepEqual(names(next.data?.rows ?? []), ["new"])
})
