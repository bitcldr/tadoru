import assert from "node:assert/strict"
import { test } from "node:test"

import {
  changedPages,
  PAGE_SIZES,
  pagerShows,
  placePhrase,
  RECORDS_SHOWN,
} from "../../../../features/zones/records/record-pages.ts"
import { pagePlace } from "../../../../lib/pages.ts"

const line = (n: number) => ({ record: `r${n}.home.arpa. 300 IN A 192.168.1.${n}`, off: false })
const lines = (count: number) => Array.from({ length: count }, (_, n) => line(n))

test("a page shows 10 records until the user picks 20, 50 or 100", () => {
  assert.equal(RECORDS_SHOWN, 10)
  assert.deepEqual(PAGE_SIZES, [10, 20, 50, 100])
})

test("the pager shows for more than one page of 10, or when the server holds more", () => {
  assert.equal(pagerShows(10, false), false)
  assert.equal(pagerShows(11, false), true)
  assert.equal(pagerShows(10, true), true)
  assert.equal(pagerShows(0, false), false)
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
