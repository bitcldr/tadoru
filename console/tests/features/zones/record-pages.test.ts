import assert from "node:assert/strict"
import { test } from "node:test"

import {
  changedPages,
  pageMoves,
  PAGE_SIZES,
  pageOfRecord,
  pagePlace,
  pagerShows,
  placePhrase,
  RECORDS_SHOWN,
} from "../../../features/zones/record-pages.ts"

const line = (n: number) => ({ record: `r${n}.home.arpa. 300 IN A 192.168.1.${n}`, off: false })
const lines = (count: number) => Array.from({ length: count }, (_, n) => line(n))

test("a page shows 10 records until the user picks 20, 50 or 100", () => {
  assert.equal(RECORDS_SHOWN, 10)
  assert.deepEqual(PAGE_SIZES, [10, 20, 50, 100])
})

test("the first page of 10 shows the first 10 records", () => {
  assert.deepEqual(pagePlace(0, 92, 10), { index: 0, pages: 10, start: 0, end: 10, total: 92 })
  assert.deepEqual(pagePlace(9, 92, 10), { index: 9, pages: 10, start: 90, end: 92, total: 92 })
})

test("a new size keeps the first record of the page on screen", () => {
  assert.equal(pageOfRecord(pagePlace(4, 92, 10).start, 20), 2)
  assert.equal(pageOfRecord(pagePlace(2, 92, 20).start, 10), 4)
  assert.equal(pageOfRecord(pagePlace(1, 92, 50).start, 100), 0)
  assert.equal(pageOfRecord(0, 50), 0)
})

test("the first page shows the first records", () => {
  assert.deepEqual(pagePlace(0, 92, 20), { index: 0, pages: 5, start: 0, end: 20, total: 92 })
})

test("the last page shows the rest", () => {
  assert.deepEqual(pagePlace(4, 92, 20), { index: 4, pages: 5, start: 80, end: 92, total: 92 })
})

test("more records keep the page, so a load of the next records stays on it", () => {
  assert.equal(pagePlace(19, 1000, 20).index, 19)
  assert.equal(pagePlace(19, 2000, 20).index, 19)
})

test("a page past the end goes to the last page", () => {
  assert.deepEqual(pagePlace(9, 48, 20), { index: 2, pages: 3, start: 40, end: 48, total: 48 })
})

test("a page before the start goes to the first page", () => {
  assert.equal(pagePlace(-1, 48, 20).index, 0)
})

test("no records give one empty page", () => {
  assert.deepEqual(pagePlace(2, 0, 20), { index: 0, pages: 1, start: 0, end: 0, total: 0 })
})

test("the pager shows for more than one page of 10, or when the server holds more", () => {
  assert.equal(pagerShows(10, false), false)
  assert.equal(pagerShows(11, false), true)
  assert.equal(pagerShows(10, true), true)
  assert.equal(pagerShows(0, false), false)
})

test("Previous cannot go from the first page, and Next cannot go from the last", () => {
  assert.deepEqual(pageMoves(pagePlace(0, 92, 20)), { previous: null, next: 1 })
  assert.deepEqual(pageMoves(pagePlace(2, 92, 20)), { previous: 1, next: 3 })
  assert.deepEqual(pageMoves(pagePlace(4, 92, 20)), { previous: 3, next: null })
  assert.deepEqual(pageMoves(pagePlace(0, 12, 20)), { previous: null, next: null })
})

test("the place names the first and the last record of the page", () => {
  assert.deepEqual(placePhrase(pagePlace(1, 92, 20), false), {
    key: "zones.pages.place",
    values: { first: 21, last: 40, total: 92 },
  })
})

test("the place says loaded while more records wait on the server", () => {
  assert.deepEqual(placePhrase(pagePlace(0, 1000, 20), true), {
    key: "zones.pages.placeMore",
    values: { first: 1, last: 20, total: 1000 },
  })
})

test("changedPages gives each other page with a changed record once, in order", () => {
  const all = lines(92)
  const changed = new Set([all[48]?.record, all[3]?.record, all[24]?.record, all[91]?.record].map(String))
  assert.deepEqual(changedPages(all, changed, 3, 20), [0, 1, 2, 4])
  assert.deepEqual(changedPages(all, changed, 1, 20), [0, 2, 4])
})

test("changedPages gives no page without a change, nor for a change on the page that shows", () => {
  const all = lines(32)
  assert.deepEqual(changedPages(all, new Set(), 0, 20), [])
  assert.deepEqual(changedPages(all, new Set([String(all[10]?.record)]), 0, 20), [])
})
