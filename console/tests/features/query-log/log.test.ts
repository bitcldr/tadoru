import assert from "node:assert/strict"
import { test } from "node:test"

import type { Queries, Query } from "../../../lib/api/queries.ts"
import {
  applyCount,
  applyNewer,
  applyOlder,
  firstLog,
  type LogState,
  newerQuery,
  newestRow,
  olderQuery,
  pageParts,
  pollPlan,
} from "../../../features/query-log/log.ts"

const NOW = 1_760_000_000_000
// The size of a page of the filters of these tests.
const PAGE_SIZE = 100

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

function names(rows: readonly Query[]): string[] {
  return rows.map((each) => each.name ?? "")
}

function answer(rows: Query[], dropped = 0, cursors: Partial<Queries> = {}): Queries {
  return {
    rows,
    dropped_in_range: dropped,
    after: "v1.0",
    caught_up: true,
    limit: PAGE_SIZE,
    ...SORTED,
    unreadable: 0,
    ...cursors,
  }
}

const SORTED = { sort: "time", order: "desc", size: 100 } as const

// A full page of rows, one per millisecond, newest first, from `newest` down.
function fullPage(newest: number): Query[] {
  return Array.from({ length: PAGE_SIZE }, (_, index) => row(newest - index, `r${newest - index}`))
}

function log(parts: Partial<LogState> = {}): LogState {
  return { rows: [], pending: [], full: false, dropped: 0, complete: false, cursor: null, origin: {}, ...parts }
}

const ANY_HOUR = { range: "1h", device: null, sort: "time", order: "desc", size: 100 } as const

test("the first page gives the rows, the dropped count, and whether older rows exist", () => {
  const short = firstLog(answer([row(NOW, "a"), row(NOW - 1, "b")], 120), ANY_HOUR)
  assert.deepEqual(names(short.rows), ["a", "b"])
  assert.deepEqual(short.pending, [])
  assert.equal(short.full, false)
  assert.equal(short.dropped, 120)
  assert.equal(short.complete, true)
  assert.equal(short.cursor, null)
  assert.equal(firstLog(answer(fullPage(NOW)), ANY_HOUR).complete, false)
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
  const step = newerQuery(
    log({ rows: [top, row(NOW - 1, "b")] }),
    { range: "1h", device: "fd00::1", sort: "time", order: "desc", size: 100 },
    NOW + 9,
  )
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
  const step = newerQuery(state, { range: "all", device: null, sort: "time", order: "desc", size: 100 }, NOW + 9)
  assert.ok(step)
  const page = [...fullPage(NOW).slice(0, PAGE_SIZE - 1), known]
  const next = applyNewer(state, step, answer(page), true)
  assert.deepEqual(names(next.rows), names(page.slice(0, PAGE_SIZE - 1)))
  assert.equal(next.complete, false)
  const older = olderQuery(next, { range: "all", device: null, sort: "time", order: "desc", size: 100 }, NOW + 9)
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
  const step = newerQuery(state, { range: "all", device: null, sort: "time", order: "desc", size: 100 }, NOW + 9)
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
  const step = olderQuery(
    log({ rows: [row(NOW, "a"), oldest] }),
    { range: "1h", device: "10.0.0.2", sort: "time", order: "desc", size: 100 },
    NOW,
  )
  assert.ok(step?.kind === "time")
  assert.deepEqual(step.query, { from: NOW - 3_600_000, device: "10.0.0.2", limit: PAGE_SIZE, to: NOW - 1 })
  assert.deepEqual(step.read, { to: NOW - 1, skip: 1 })
  assert.equal(step.oldest, oldest)
})

test("the older read still runs when the range starts at the oldest row", () => {
  const state = log({ rows: [row(NOW - 3_600_000, "a")] })
  const step = olderQuery(state, ANY_HOUR, NOW)
  assert.ok(step?.kind === "time")
  assert.equal(step.query.from, step.read.to)
})

test("no older read once the range starts after the oldest row", () => {
  const state = log({ rows: [row(NOW - 3_600_001, "a")] })
  assert.equal(olderQuery(state, ANY_HOUR, NOW), null)
  assert.ok(olderQuery(state, { range: "all", device: null, sort: "time", order: "desc", size: 100 }, NOW))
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
  const step = olderQuery(state, { range: "all", device: null, sort: "time", order: "desc", size: 100 }, NOW)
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

// A sort other than newest first pages with the cursor of the server, and its poll counts the
// rows written since. The table never changes under a sort until the first page is read again.
const SLOWEST = { range: "1h", device: null, sort: "duration", order: "desc", size: 100 } as const

test("a sorted first page keeps the cursors, and an answer without before is the last page", () => {
  const first = firstLog(answer([row(NOW, "a")], 0, { before: "b1", after: "a1" }), SLOWEST)
  assert.deepEqual(first.cursor, { before: "b1", after: "a1", fresh: 0 })
  assert.equal(first.complete, false)
  assert.equal(firstLog(answer(fullPage(NOW), 0, { after: "a1" }), SLOWEST).complete, true)
})

test("the next page under a sort sends before with the sort, and goes below the rows", () => {
  const state = log({ rows: [row(NOW, "a")], cursor: { before: "b1", after: "a1", fresh: 0 } })
  const step = olderQuery(state, SLOWEST, NOW)
  assert.ok(step?.kind === "cursor")
  assert.deepEqual(step.query, {
    from: NOW - 3_600_000,
    limit: PAGE_SIZE,
    sort: "duration",
    order: "desc",
    before: "b1",
  })
  const next = applyOlder(state, step, answer([row(NOW - 9, "b")], 0, { before: "b2" }))
  assert.deepEqual(names(next.rows), ["a", "b"])
  assert.deepEqual(next.cursor, { before: "b2", after: "a1", fresh: 0 })
  assert.equal(next.complete, false)
  assert.equal(applyOlder(next, step, answer([row(NOW - 10, "c")])), next)
  assert.equal(applyOlder(state, step, answer([])).complete, true)
  assert.equal(olderQuery(log({ cursor: { before: null, after: "a1", fresh: 0 } }), SLOWEST, NOW), null)
})

test("the poll under a sort counts the new rows, and leaves the table", () => {
  const state = log({ rows: [row(NOW, "a")], cursor: { before: null, after: "a1", fresh: 0 } })
  const plan = pollPlan(state, SLOWEST, NOW + 9)
  assert.ok(plan.kind === "count")
  assert.deepEqual(plan.step.query, {
    from: NOW + 9 - 3_600_000,
    limit: PAGE_SIZE,
    sort: "duration",
    order: "desc",
    after: "a1",
  })
  const counted = applyCount(state, plan.step, answer([row(NOW + 2, "n"), row(NOW + 1, "m")], 0, { after: "a2" }))
  assert.equal(counted.rows, state.rows)
  assert.deepEqual(counted.cursor, { before: null, after: "a2", fresh: 2 })
  assert.equal(applyCount(counted, plan.step, answer([row(NOW + 3, "o")], 0, { after: "a3" })), counted)
  assert.equal(applyCount(state, plan.step, answer([], 0, { after: "a1" })), state)
})

test("a poll under a sort with no row and a new after moves after, and keeps the count", () => {
  const state = log({ rows: [row(NOW, "a")], cursor: { before: null, after: "a1", fresh: 2 } })
  const plan = pollPlan(state, SLOWEST, NOW)
  assert.ok(plan.kind === "count")
  const moved = applyCount(state, plan.step, answer([], 0, { after: "a2", caught_up: false }))
  assert.deepEqual(moved.cursor, { before: null, after: "a2", fresh: 2 })
})

test("newest first, a page with no row is empty, and under a sort it can still have a next page", () => {
  assert.deepEqual(pageParts(log()), { empty: true, next: false })
  assert.deepEqual(pageParts(log({ rows: [row(NOW, "a")] })), { empty: false, next: true })
  assert.deepEqual(pageParts(log({ rows: [row(NOW, "a")], complete: true })), { empty: false, next: false })
  const sorted = { before: "b1", after: "a1", fresh: 0 }
  assert.deepEqual(pageParts(log({ cursor: sorted })), { empty: false, next: true })
  assert.deepEqual(pageParts(log({ cursor: { ...sorted, before: null }, complete: true })), {
    empty: true,
    next: false,
  })
})

// The server says in `limit` the size that it used, so a page of 50 rows is full at 50.
test("a page of the size that the server used is full, and older rows can wait", () => {
  const filters = { ...ANY_HOUR, size: 50 } as const
  const rows = fullPage(NOW).slice(0, 50)
  assert.equal(firstLog(answer(rows, 0, { limit: 50 }), filters).complete, false)
  assert.equal(firstLog(answer(rows.slice(1), 0, { limit: 50 }), filters).complete, true)
  assert.equal(olderQuery(firstLog(answer(rows, 0, { limit: 50 }), filters), filters, NOW)?.query.limit, 50)
})
