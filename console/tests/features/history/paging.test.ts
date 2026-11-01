import assert from "node:assert/strict"
import { test } from "node:test"

import { FIRST_PAGE, REVISIONS_PAGE } from "../../../features/history/paging.ts"

test("the first page asks for the newest page of 200", () => {
  assert.deepEqual(FIRST_PAGE, { limit: 200 })
  assert.equal(REVISIONS_PAGE, 200)
})
