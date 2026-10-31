import assert from "node:assert/strict"
import { test } from "node:test"

import type { RecordsPage } from "../../../lib/api/zones.ts"
import { afterPage, firstPage, loadMoreCount, nextPage } from "../../../features/zones/paging.ts"

const LINE_A = { record: "a.home.arpa. 300 IN A 192.168.1.1", off: false }
const LINE_B = { record: "b.home.arpa. 300 IN A 192.168.1.2", off: true }

function page(parts: Partial<RecordsPage> = {}): RecordsPage {
  return { zone: "home-arpa", version: "v1", records: [LINE_A], ...parts }
}

test("the first page asks with no from and no version", () => {
  assert.deepEqual(firstPage(), {})
})

test("the next page asks with from and version of the page before", () => {
  assert.deepEqual(nextPage(page({ next: 1000, version: "v7" })), { from: 1000, version: "v7" })
})

test("there is no next page without next", () => {
  assert.equal(nextPage(page()), null)
})

test("afterPage adds the lines of a page and names the next page", () => {
  const step = afterPage([LINE_A], { ok: true, data: page({ records: [LINE_B], next: 2000 }), etag: undefined })
  assert.deepEqual(step, { kind: "loaded", records: [LINE_A, LINE_B], next: { from: 2000, version: "v1" } })
})

test("afterPage of the last page has no next page", () => {
  const step = afterPage([], { ok: true, data: page(), etag: undefined })
  assert.deepEqual(step, { kind: "loaded", records: [LINE_A], next: null })
})

test("afterPage starts again from the first page after a 409", () => {
  const problem = { type: "/problems/records-moved", title: "Moved", status: 409 }
  const step = afterPage([LINE_A, LINE_B], { ok: false, problem })
  assert.deepEqual(step, {
    kind: "restart",
    records: [],
    next: {},
    notice: { key: "zones.recordsMoved", values: {} },
  })
})

test("afterPage keeps another problem", () => {
  const problem = { type: "/problems/zone-not-found", title: "No zone", status: 404 }
  assert.deepEqual(afterPage([LINE_A], { ok: false, problem }), { kind: "failed", records: [LINE_A], problem })
})

test("loadMoreCount follows the last page, and defaults to 1000", () => {
  assert.equal(loadMoreCount(0), 1000)
  assert.equal(loadMoreCount(250), 250)
})
