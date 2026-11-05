import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../lib/api/problem.ts"
import { busyRetryMs, isBusy } from "../../lib/busy-retry.ts"

function problem(status: number): Problem {
  return { type: "about:blank", title: "", status }
}

test("isBusy is true for a 429 only", () => {
  assert.equal(isBusy(problem(429)), true)
  assert.equal(isBusy(problem(500)), false)
  assert.equal(isBusy(problem(503)), false)
})

// A stopped browse still runs on the server, so the next browse can get a
// 429. The page waits one second and reads once more.
test("busyRetryMs waits one second after the first 429 only", () => {
  assert.equal(busyRetryMs(problem(429), 0), 1000)
  assert.equal(busyRetryMs(problem(429), 1), null)
  assert.equal(busyRetryMs(problem(500), 0), null)
})
