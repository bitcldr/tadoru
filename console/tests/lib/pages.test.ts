// lib/pages.ts: the pages of a list that the console holds whole. The devices
// and the records of a zone page with these functions (07.07 task 11).
import assert from "node:assert/strict"
import { test } from "node:test"

import { pageMoves, pageOfStart, pagePlace } from "../../lib/pages.ts"

test("the first page shows the first items, and the last page the rest", () => {
  assert.deepEqual(pagePlace(0, 92, 10), { index: 0, pages: 10, start: 0, end: 10, total: 92 })
  assert.deepEqual(pagePlace(9, 92, 10), { index: 9, pages: 10, start: 90, end: 92, total: 92 })
  assert.deepEqual(pagePlace(0, 92, 20), { index: 0, pages: 5, start: 0, end: 20, total: 92 })
  assert.deepEqual(pagePlace(4, 92, 20), { index: 4, pages: 5, start: 80, end: 92, total: 92 })
  assert.deepEqual(pagePlace(1, 128, 50), { index: 1, pages: 3, start: 50, end: 100, total: 128 })
})

test("more items keep the page, so a load of the next records stays on it", () => {
  assert.equal(pagePlace(19, 1000, 20).index, 19)
  assert.equal(pagePlace(19, 2000, 20).index, 19)
})

test("a page past the end is the last page, and one before the start is the first", () => {
  assert.deepEqual(pagePlace(9, 48, 20), { index: 2, pages: 3, start: 40, end: 48, total: 48 })
  assert.deepEqual(pagePlace(9, 128, 50), { index: 2, pages: 3, start: 100, end: 128, total: 128 })
  assert.deepEqual(pagePlace(-1, 128, 50), { index: 0, pages: 3, start: 0, end: 50, total: 128 })
})

test("no items give one empty page", () => {
  assert.deepEqual(pagePlace(2, 0, 20), { index: 0, pages: 1, start: 0, end: 0, total: 0 })
  assert.deepEqual(pagePlace(0, 0, 50), { index: 0, pages: 1, start: 0, end: 0, total: 0 })
})

test("Previous cannot go from the first page, and Next cannot go from the last", () => {
  assert.deepEqual(pageMoves(pagePlace(0, 92, 20)), { previous: null, next: 1 })
  assert.deepEqual(pageMoves(pagePlace(2, 92, 20)), { previous: 1, next: 3 })
  assert.deepEqual(pageMoves(pagePlace(4, 92, 20)), { previous: 3, next: null })
  assert.deepEqual(pageMoves(pagePlace(0, 12, 20)), { previous: null, next: null })
})

test("a new size keeps the first item of the page on screen", () => {
  assert.equal(pageOfStart(pagePlace(4, 92, 10).start, 20), 2)
  assert.equal(pageOfStart(pagePlace(2, 92, 20).start, 10), 4)
  assert.equal(pageOfStart(pagePlace(1, 92, 50).start, 100), 0)
  assert.equal(pageOfStart(50, 25), 2)
  assert.equal(pageOfStart(100, 50), 2)
  assert.equal(pageOfStart(0, 50), 0)
})
