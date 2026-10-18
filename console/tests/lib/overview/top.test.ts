import assert from "node:assert/strict"
import { test } from "node:test"

import type { Rank } from "../../../lib/api/stats.ts"
import { deviceHref, topRows } from "../../../lib/overview/top.ts"

function rank(key: string, queries: number, blocked = 0): Rank {
  return { key, queries, blocked }
}

test("topRows leaves out the other row", () => {
  const rows = topRows([rank("a.example", 50, 10), rank("b.example", 20), rank("other", 500, 40)], 10)
  assert.deepEqual(
    rows.map((row) => row.key),
    ["a.example", "b.example"],
  )
})

test("topRows keeps 10 rows in the order of the server", () => {
  const ranks = Array.from({ length: 12 }, (_, index) => rank(`n${index}.example`, 100 - index))
  const rows = topRows([...ranks, rank("other", 9)], 10)
  assert.equal(rows.length, 10)
  assert.deepEqual(
    rows.map((row) => row.key),
    ranks.slice(0, 10).map((item) => item.key),
  )
})

test("each row gives its queries and the blocked share", () => {
  const rows = topRows([rank("a.example", 200, 50), rank("b.example", 0, 0)], 10)
  assert.deepEqual(rows, [
    { key: "a.example", queries: 200, blocked: 50, blockedShare: 0.25 },
    { key: "b.example", queries: 0, blocked: 0, blockedShare: 0 },
  ])
})

test("no ranks give no rows", () => {
  assert.deepEqual(topRows([], 10), [])
  assert.deepEqual(topRows([rank("other", 4)], 10), [])
})

test("deviceHref opens the query log of one device", () => {
  assert.equal(deviceHref("192.168.1.20"), "/queries/?device=192.168.1.20")
})

test("deviceHref encodes the colons of an IPv6 address", () => {
  assert.equal(deviceHref("fd00::1"), "/queries/?device=fd00%3A%3A1")
})
