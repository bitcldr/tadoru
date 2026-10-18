import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import {
  firstPage,
  isAddress,
  logHref,
  logSpan,
  mergeNewRows,
  newerRead,
  olderPage,
  PAGE_SIZE,
  parseFilters,
  type RowsState,
  showPending,
  takeNewer,
  takeOlder,
} from "../../../lib/queries/paging.ts"

const NOW = 1_760_000_000_000

// A row with a name that tells the rows of one millisecond apart.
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

function state(parts: Partial<RowsState> = {}): RowsState {
  return { rows: [], pending: [], full: false, ...parts }
}

test("the first page sends no to, and asks for a full page", () => {
  const read = firstPage({ range: "1h", device: "192.168.1.20" }, NOW)
  assert.deepEqual(read, { from: NOW - 3_600_000, device: "192.168.1.20", limit: PAGE_SIZE })
  assert.equal("to" in read, false)
})

test("the first page starts each range at its length before now", () => {
  assert.equal(firstPage({ range: "24h", device: null }, NOW).from, NOW - 86_400_000)
  assert.equal(firstPage({ range: "7d", device: null }, NOW).from, NOW - 604_800_000)
})

test("the first page of everything and of any device sends neither from nor client", () => {
  assert.deepEqual(firstPage({ range: "all", device: null }, NOW), { limit: PAGE_SIZE })
})

test("olderPage keeps the oldest millisecond inside and counts its known rows", () => {
  const rows = [row(30, "a"), row(20, "b"), row(10, "c"), row(10, "d")]
  assert.deepEqual(olderPage(rows), { to: 10, skip: 2 })
})

test("olderPage has no read before the first rows", () => {
  assert.equal(olderPage([]), null)
})

test("takeOlder skips the known rows of the oldest millisecond, which come first", () => {
  const known = [row(20, "a"), row(10, "b"), row(10, "c")]
  const read = olderPage(known)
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

test("olderPage moves back at a full page of the default size", () => {
  const rows = Array.from({ length: PAGE_SIZE }, (_, index) => row(10, `r${String(index)}`))
  assert.deepEqual(olderPage(rows), { to: 9, skip: 0 })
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

test("isAddress takes IPv4 addresses", () => {
  for (const text of ["192.168.1.20", "0.0.0.0", "255.255.255.255", "10.0.0.1"]) {
    assert.equal(isAddress(text), true, text)
  }
})

test("isAddress takes IPv6 addresses", () => {
  for (const text of [
    "::1",
    "::",
    "fe80::1",
    "2001:db8::8a2e:370:7334",
    "::ffff:192.0.2.1",
    "::192.0.2.1",
    "1:2:3:4:5:6:1.2.3.4",
  ]) {
    assert.equal(isAddress(text), true, text)
  }
})

test("isAddress refuses text that is not one address", () => {
  const cases = [
    "",
    "laptop",
    "256.1.1.1",
    "1.2.3",
    "1.2.3.4.5",
    "01.2.3.4",
    " 1.2.3.4",
    "1.2.3.4/24",
    "1:2:3:4:5:6:7:8:9",
    "2001:db8::1::2",
    "fe80::1%eth0",
    "[::1]",
    "::1]:80/x",
    "gggg::1",
    "1.2.3.4::",
    "1.2.3.4::1",
    "::1.2.3.4:1",
    "1:2:3:4:5:6:7:1.2.3.4",
  ]
  for (const text of cases) {
    assert.equal(isAddress(text), false, text)
  }
})

test("parseFilters reads the range and the device of the query string", () => {
  const params = new URLSearchParams("range=7d&device=192.168.1.20")
  assert.deepEqual(parseFilters(params), { range: "7d", device: "192.168.1.20" })
})

test("parseFilters gives the last hour and any device by default", () => {
  assert.deepEqual(parseFilters(new URLSearchParams("")), { range: "1h", device: null })
})

test("parseFilters gives the last hour for an unknown range", () => {
  for (const text of ["30d", "1H", "", "all "]) {
    assert.equal(parseFilters(new URLSearchParams({ range: text })).range, "1h", text)
  }
  assert.equal(parseFilters(new URLSearchParams("range=all")).range, "all")
})

test("parseFilters keeps a device that is not an address, so the field can name it", () => {
  assert.deepEqual(parseFilters(new URLSearchParams("device=laptop")), {
    range: "1h",
    device: "laptop",
  })
  assert.equal(parseFilters(new URLSearchParams("device=")).device, null)
})

// The server counts whole hours, from the bucket that starts at or after
// `from`. So `from` goes down to the start of its UTC hour, and the counts
// hold the whole range.
test("logSpan gives the range from the start of its first hour up to now", () => {
  const hour = 3_600_000
  const floor = (at: number) => Math.floor(at / hour) * hour
  assert.deepEqual(logSpan("1h", NOW), { from: floor(NOW - hour), to: NOW })
  assert.deepEqual(logSpan("24h", NOW), { from: floor(NOW - 86_400_000), to: NOW })
  assert.deepEqual(logSpan("7d", NOW), { from: floor(NOW - 604_800_000), to: NOW })
  assert.deepEqual(logSpan("all", NOW), { from: 0, to: NOW })
  assert.ok(logSpan("1h", NOW).from < NOW - hour)
})

test("logHref keeps the filters in the query string, and leaves out the defaults", () => {
  assert.equal(logHref({ range: "1h", device: null }), "/queries/")
  assert.equal(logHref({ range: "24h", device: null }), "/queries/?range=24h")
  assert.equal(logHref({ range: "1h", device: "10.0.0.7" }), "/queries/?device=10.0.0.7")
  assert.equal(logHref({ range: "all", device: "fd00::1" }), "/queries/?range=all&device=fd00%3A%3A1")
})

test("logHref gives back the filters that parseFilters reads", () => {
  const filters = { range: "7d", device: "2001:db8::7" } as const
  const query = logHref(filters).split("?")[1] ?? ""
  assert.deepEqual(parseFilters(new URLSearchParams(query)), filters)
})
