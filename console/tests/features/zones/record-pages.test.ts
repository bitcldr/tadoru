import assert from "node:assert/strict"
import { test } from "node:test"

import {
  changedPages,
  pageMoves,
  pagePlace,
  pagerShows,
  placePhrase,
  RECORDS_SHOWN,
} from "../../../features/zones/record-pages.ts"

const line = (n: number) => ({ record: `r${n}.home.arpa. 300 IN A 192.168.1.${n}`, off: false })
const lines = (count: number) => Array.from({ length: count }, (_, n) => line(n))

test("a page shows 50 records", () => {
  assert.equal(RECORDS_SHOWN, 50)
})

test("the first page shows the first records", () => {
  assert.deepEqual(pagePlace(0, 230), { index: 0, pages: 5, start: 0, end: 50, total: 230 })
})

test("the last page shows the rest", () => {
  assert.deepEqual(pagePlace(4, 230), { index: 4, pages: 5, start: 200, end: 230, total: 230 })
})

test("more records keep the page, so a load of the next records stays on it", () => {
  assert.equal(pagePlace(19, 1000).index, 19)
  assert.equal(pagePlace(19, 2000).index, 19)
})

test("a page past the end goes to the last page", () => {
  assert.deepEqual(pagePlace(9, 120), { index: 2, pages: 3, start: 100, end: 120, total: 120 })
})

test("a page before the start goes to the first page", () => {
  assert.equal(pagePlace(-1, 120).index, 0)
})

test("no records give one empty page", () => {
  assert.deepEqual(pagePlace(2, 0), { index: 0, pages: 1, start: 0, end: 0, total: 0 })
})

test("the pager shows for more than one page, or when the server holds more", () => {
  assert.equal(pagerShows(50, false), false)
  assert.equal(pagerShows(51, false), true)
  assert.equal(pagerShows(20, true), true)
  assert.equal(pagerShows(0, false), false)
})

test("Previous cannot go from the first page, and Next cannot go from the last", () => {
  assert.deepEqual(pageMoves(pagePlace(0, 230)), { previous: null, next: 1 })
  assert.deepEqual(pageMoves(pagePlace(2, 230)), { previous: 1, next: 3 })
  assert.deepEqual(pageMoves(pagePlace(4, 230)), { previous: 3, next: null })
  assert.deepEqual(pageMoves(pagePlace(0, 30)), { previous: null, next: null })
})

test("the place names the first and the last record of the page", () => {
  assert.deepEqual(placePhrase(pagePlace(1, 230), false), {
    key: "zones.pages.place",
    values: { first: 51, last: 100, total: 230 },
  })
})

test("the place says loaded while more records wait on the server", () => {
  assert.deepEqual(placePhrase(pagePlace(0, 1000), true), {
    key: "zones.pages.placeMore",
    values: { first: 1, last: 50, total: 1000 },
  })
})

test("changedPages gives each other page with a changed record once, in order", () => {
  const all = lines(230)
  const changed = new Set([all[120]?.record, all[3]?.record, all[60]?.record, all[229]?.record].map(String))
  assert.deepEqual(changedPages(all, changed, 3), [0, 1, 2, 4])
  assert.deepEqual(changedPages(all, changed, 1), [0, 2, 4])
})

test("changedPages gives no page without a change, nor for a change on the page that shows", () => {
  const all = lines(80)
  assert.deepEqual(changedPages(all, new Set(), 0), [])
  assert.deepEqual(changedPages(all, new Set([String(all[10]?.record)]), 0), [])
})
