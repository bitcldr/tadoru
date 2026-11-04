import assert from "node:assert/strict"
import { test } from "node:test"

import type { Rank } from "../../lib/api/stats.ts"
import { stringifySearch } from "../../lib/nav-target.ts"
import { blockedRows, deviceHref, topRows } from "../../lib/top-rows.ts"

// The address that a link target gives, as the router writes it.
const address = ({ to, search }: { to: string; search: Record<string, unknown> }) => `${to}${stringifySearch(search)}`

function rank(key: string, queries: number, blocked = 0): Rank {
  return { key, queries, blocked }
}

test("topRows leaves out the other row", () => {
  const rows = topRows([rank("a.example", 50, 10), rank("b.example", 20), rank("other", 500, 40)])
  assert.deepEqual(
    rows.map((row) => row.key),
    ["a.example", "b.example"],
  )
})

test("topRows keeps the rows in the order of the server", () => {
  const ranks = Array.from({ length: 10 }, (_, index) => rank(`n${index}.example`, 100 - index))
  const rows = topRows([...ranks, rank("other", 9)])
  assert.deepEqual(
    rows.map((row) => row.key),
    ranks.map((item) => item.key),
  )
})

test("each row gives its queries and its blocked queries", () => {
  const rows = topRows([rank("a.example", 200, 50), rank("b.example", 0, 0)])
  assert.deepEqual(rows, [
    { key: "a.example", queries: 200, blocked: 50 },
    { key: "b.example", queries: 0, blocked: 0 },
  ])
})

test("no ranks give no rows", () => {
  assert.deepEqual(topRows([]), [])
  assert.deepEqual(topRows([rank("other", 4)]), [])
})

test("deviceHref opens the query log of one device over the range of the overview", () => {
  assert.equal(address(deviceHref("192.168.1.20", "24h")), "/queries/?range=24h&device=192.168.1.20")
  assert.equal(address(deviceHref("192.168.1.20", "7d")), "/queries/?range=7d&device=192.168.1.20")
})

// The query log has no range of 30 days. Its next range is all the rows.
test("deviceHref opens all the rows of the device for 30 days", () => {
  assert.equal(address(deviceHref("192.168.1.20", "30d")), "/queries/?range=all&device=192.168.1.20")
})

test("deviceHref encodes the colons of an IPv6 address", () => {
  assert.equal(address(deviceHref("fd00::1", "24h")), "/queries/?range=24h&device=fd00%3A%3A1")
})

test("blockedRows leaves out the other row, and keeps the order and the counts of the server", () => {
  const names = [
    { key: "ads.example.", blocked: 412 },
    { key: "other", blocked: 18 },
    { key: "track.example.", blocked: 40 },
  ]
  assert.deepEqual(blockedRows(names), [
    { key: "ads.example.", blocked: 412 },
    { key: "track.example.", blocked: 40 },
  ])
  assert.deepEqual(blockedRows([{ key: "other", blocked: 3 }]), [])
})
