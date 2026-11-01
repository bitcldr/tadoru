import assert from "node:assert/strict"
import { test } from "node:test"

import { afterOlderPage, loadedPages, pageBelow, pagesLoaded, smallest } from "../../lib/older-pages.ts"

type Row = { n: number }
const number = (row: Row) => row.n
const rows = (...ns: number[]): Row[] => ns.map((n) => ({ n }))

test("smallest gives the smallest number wherever it is, and null with no rows", () => {
  assert.equal(smallest(rows(30, 10, 20), number), 10)
  assert.equal(smallest([], number), null)
})

test("loadedPages offers more only for a paged list that has rows", () => {
  const first = rows(3, 2)
  assert.equal(loadedPages(first, null, true).more, true)
  assert.equal(loadedPages(first, null, false).more, false)
  assert.equal(loadedPages([], null, true).more, false)
})

test("loadedPages keeps the older pages only under their own first page", () => {
  const first = rows(3, 2)
  const older = afterOlderPage(
    first,
    loadedPages(first, null, true),
    { ok: true, data: rows(1), etag: undefined },
    number,
  )
  assert.deepEqual(loadedPages(first, older, true).rows, rows(3, 2, 1))
  assert.deepEqual(loadedPages(rows(4, 3), older, true).rows, rows(4, 3))
})

test("afterOlderPage ends the list on an empty page or a page with no new row", () => {
  const first = rows(3, 2)
  const before = loadedPages(first, null, true)
  assert.equal(afterOlderPage(first, before, { ok: true, data: [], etag: undefined }, number).oldest, true)
  assert.equal(afterOlderPage(first, before, { ok: true, data: rows(2), etag: undefined }, number).oldest, true)
  assert.equal(afterOlderPage(first, before, { ok: true, data: rows(2, 1), etag: undefined }, number).oldest, false)
})

test("afterOlderPage keeps the rows loaded and the problem of a failed page, and the next page clears it", () => {
  const first = rows(3, 2)
  const problem = { type: "/problems/bad-request", title: "The request cannot be read", status: 400 }
  const failed = afterOlderPage(first, loadedPages(first, null, true), { ok: false, problem }, number)
  assert.deepEqual(loadedPages(first, failed, true), { rows: first, more: true, oldest: false, problem })
  const next = afterOlderPage(
    first,
    loadedPages(first, failed, true),
    { ok: true, data: rows(1), etag: undefined },
    number,
  )
  assert.equal(next.problem, null)
  assert.equal(next.oldest, false)
})

// The pages of an infinite query (07-server-state.md, "What each rule of today becomes").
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
