import assert from "node:assert/strict"
import { test } from "node:test"

import { pageBelow, pagesLoaded, smallest } from "../../lib/older-pages.ts"

type Row = { n: number }
const number = (row: Row) => row.n
const rows = (...ns: number[]): Row[] => ns.map((n) => ({ n }))

test("smallest gives the smallest number wherever it is, and null with no rows", () => {
  assert.equal(smallest(rows(30, 10, 20), number), 10)
  assert.equal(smallest([], number), null)
})

test("pageBelow starts under the smallest number loaded, and only for a paged list with rows", () => {
  assert.equal(pageBelow([rows(3, 2)], number, true), 2)
  assert.equal(pageBelow([rows(3, 2), rows(1)], number, true), 1)
  assert.equal(pageBelow([rows(3, 2)], number, false), undefined)
  assert.equal(pageBelow([[]], number, true), undefined)
  assert.equal(pageBelow([], number, true), undefined)
})

test("pageBelow ends the list on an empty page or a page with no new row", () => {
  assert.equal(pageBelow([rows(3, 2), []], number, true), undefined)
  assert.equal(pageBelow([rows(3, 2), rows(2)], number, true), undefined)
  assert.equal(pageBelow([rows(3, 2), rows(2, 1)], number, true), 1)
})

test("pagesLoaded gives each row once, offers more until the end, and keeps the problem of a page", () => {
  const problem = { type: "about:blank", title: "Internal", status: 500 }
  assert.deepEqual(pagesLoaded([rows(3, 2)], number, true, null), {
    rows: rows(3, 2),
    more: true,
    oldest: false,
    problem: null,
  })
  assert.deepEqual(pagesLoaded([rows(3, 2), rows(2, 1)], number, true, problem), {
    rows: rows(3, 2, 1),
    more: true,
    oldest: false,
    problem,
  })
  assert.deepEqual(pagesLoaded([rows(3, 2), []], number, true, null), {
    rows: rows(3, 2),
    more: false,
    oldest: true,
    problem: null,
  })
  assert.deepEqual(pagesLoaded([rows(3, 2)], number, false, null).more, false)
})
