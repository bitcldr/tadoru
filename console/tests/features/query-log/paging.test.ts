import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import {
  firstPage,
  mergeNewRows,
  newerRead,
  olderPage,
  type RowsState,
  showPending,
  takeNewer,
  takeOlder,
} from "../../../features/query-log/paging.ts"

const NOW = 1_760_000_000_000
// The size of a page of the filters of these tests.
const PAGE_SIZE = 100

// A row with a name that tells the rows of one millisecond apart.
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

function state(parts: Partial<RowsState> = {}): RowsState {
  return { rows: [], pending: [], full: false, ...parts }
}

test("the first page sends no to, and asks for a full page", () => {
  const read = firstPage({ range: "1h", device: "192.168.1.20", sort: "time", order: "desc", size: 100 }, NOW)
  assert.deepEqual(read, { from: NOW - 3_600_000, device: "192.168.1.20", limit: PAGE_SIZE })
  assert.equal("to" in read, false)
})

test("the first page starts each range at its length before now", () => {
  assert.equal(
    firstPage({ range: "24h", device: null, sort: "time", order: "desc", size: 100 }, NOW).from,
    NOW - 86_400_000,
  )
  assert.equal(
    firstPage({ range: "7d", device: null, sort: "time", order: "desc", size: 100 }, NOW).from,
    NOW - 604_800_000,
  )
})

test("the first page of everything and of any device sends neither from nor client", () => {
  assert.deepEqual(firstPage({ range: "all", device: null, sort: "time", order: "desc", size: 100 }, NOW), {
    limit: PAGE_SIZE,
  })
})

test("olderPage keeps the oldest millisecond inside and counts its known rows", () => {
  const rows = [row(30, "a"), row(20, "b"), row(10, "c"), row(10, "d")]
  assert.deepEqual(olderPage(rows, PAGE_SIZE), { to: 10, skip: 2 })
})

test("olderPage has no read before the first rows", () => {
  assert.equal(olderPage([], PAGE_SIZE), null)
})

test("takeOlder skips the known rows of the oldest millisecond, which come first", () => {
  const known = [row(20, "a"), row(10, "b"), row(10, "c")]
  const read = olderPage(known, PAGE_SIZE)
  assert.ok(read)
  const answer = [row(10, "b"), row(10, "c"), row(10, "d"), row(5, "e")]
  assert.deepEqual(names(takeOlder(answer, read)), ["d", "e"])
})

test("takeOlder skips no row of another millisecond", () => {
  const answer = [row(9, "x"), row(8, "y")]
  assert.deepEqual(names(takeOlder(answer, { to: 10, skip: 2 })), ["x", "y"])
})

test("a full page with no new row moves one millisecond back", () => {
  const rows = Array.from({ length: 4 }, (_, index) => row(10, `r${String(index)}`))
  assert.deepEqual(olderPage(rows, 4), { to: 9, skip: 0 })
  assert.deepEqual(olderPage(rows.slice(1), 4), { to: 10, skip: 3 })
})

test("olderPage moves back at a full page of the size", () => {
  const rows = Array.from({ length: PAGE_SIZE }, (_, index) => row(10, `r${String(index)}`))
  assert.deepEqual(olderPage(rows, PAGE_SIZE), { to: 9, skip: 0 })
})

test("newerRead sends no to, and counts the known rows of the newest millisecond", () => {
  const rows = [row(30, "a"), row(30, "b"), row(20, "c")]
  const read = newerRead(rows)
  assert.deepEqual(read, { from: 30, skip: 2 })
  assert.ok(read)
  assert.equal("to" in read, false)
})

test("newerRead has no read before the first rows", () => {
  assert.equal(newerRead([]), null)
})

test("takeNewer skips the known rows of the newest millisecond, which come last", () => {
  const read = newerRead([row(30, "a"), row(30, "b"), row(20, "c")])
  assert.ok(read)
  const answer = [row(40, "x"), row(30, "y"), row(30, "a"), row(30, "b")]
  assert.deepEqual(names(takeNewer(answer, read)), ["x", "y"])
})

test("takeNewer gives nothing when no row is new", () => {
  const answer = [row(30, "a"), row(30, "b")]
  assert.deepEqual(takeNewer(answer, { from: 30, skip: 2 }), [])
})

test("mergeNewRows puts the new rows above the others at the top", () => {
  const before = state({ rows: [row(20, "a")] })
  const after = mergeNewRows(before, { rows: [row(30, "x")], full: false }, true)
  assert.deepEqual(names(after.rows), ["x", "a"])
  assert.deepEqual(after.pending, [])
  assert.equal(after.full, false)
})

test("mergeNewRows at the top also shows the rows that waited", () => {
  const before = state({ rows: [row(20, "a")], pending: [row(25, "p")] })
  const after = mergeNewRows(before, { rows: [row(30, "x")], full: false }, true)
  assert.deepEqual(names(after.rows), ["x", "p", "a"])
  assert.deepEqual(after.pending, [])
})

test("mergeNewRows holds the new rows in pending further down", () => {
  const before = state({ rows: [row(20, "a")], pending: [row(25, "p")] })
  const after = mergeNewRows(before, { rows: [row(30, "x")], full: false }, false)
  assert.deepEqual(names(after.rows), ["a"])
  assert.deepEqual(names(after.pending), ["x", "p"])
  assert.equal(after.full, false)
})

test("mergeNewRows keeps the state when no row is new", () => {
  const before = state({ rows: [row(20, "a")] })
  assert.equal(mergeNewRows(before, { rows: [], full: false }, false), before)
})

test("mergeNewRows marks a full page further down, and holds no pending rows", () => {
  const before = state({ rows: [row(20, "a")], pending: [row(25, "p")] })
  const after = mergeNewRows(before, { rows: [row(30, "x")], full: true }, false)
  assert.deepEqual(names(after.rows), ["a"])
  assert.deepEqual(after.pending, [])
  assert.equal(after.full, true)
})

test("mergeNewRows at the top takes a full page as the new first page", () => {
  const before = state({ rows: [row(20, "a")], pending: [row(25, "p")] })
  const after = mergeNewRows(before, { rows: [row(30, "x")], full: true }, true)
  assert.deepEqual(after, { rows: [row(30, "x")], pending: [], full: false })
})

test("showPending puts the waiting rows on top", () => {
  const before = state({ rows: [row(20, "a")], pending: [row(30, "x")] })
  const after = showPending(before)
  assert.deepEqual(names(after.rows), ["x", "a"])
  assert.deepEqual(after.pending, [])
})

test("the first page of a sort sends its sort and order, and newest first sends neither", () => {
  const slowest = firstPage({ range: "all", device: null, sort: "duration", order: "desc", size: 100 }, NOW)
  assert.deepEqual(slowest, { limit: PAGE_SIZE, sort: "duration", order: "desc" })
  const oldest = firstPage({ range: "all", device: null, sort: "time", order: "asc", size: 100 }, NOW)
  assert.deepEqual(oldest, { limit: PAGE_SIZE, sort: "time", order: "asc" })
})

test("each read asks for a page of the size of the filters", () => {
  for (const size of [50, 100, 250] as const) {
    const read = firstPage({ range: "all", device: null, sort: "time", order: "desc", size }, NOW)
    assert.deepEqual(read, { limit: size })
  }
})
