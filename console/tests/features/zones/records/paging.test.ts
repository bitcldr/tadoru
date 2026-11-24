import assert from "node:assert/strict"
import { test } from "node:test"

import type { RecordsPage } from "../../../../lib/api/zones.ts"
import { firstPage, loadMoreCount, nextPage } from "../../../../features/zones/records/paging.ts"

const LINE_A = { record: "a.home.arpa. 300 IN A 192.168.1.1", off: false }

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

test("loadMoreCount follows the last page, and defaults to 1000", () => {
  assert.equal(loadMoreCount(0), 1000)
  assert.equal(loadMoreCount(250), 250)
})
