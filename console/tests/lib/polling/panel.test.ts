import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { panelOf, pollFailure } from "../../../lib/polling/panel.ts"

const PROBLEM: Problem = { type: "console/network", title: "No answer", status: 0 }
const OTHER: Problem = { type: "about:blank", title: "Busy", status: 503 }

test("the poll bar names the first problem of a panel that keeps data", () => {
  const first = { data: null, problem: OTHER }
  const kept = { data: 3, problem: PROBLEM }
  assert.equal(pollFailure([first, kept, { data: 4, problem: OTHER }]), PROBLEM)
})

test("the poll bar names no problem when every panel works or shows its own error", () => {
  assert.equal(pollFailure([]), null)
  assert.equal(
    pollFailure([
      { data: 1, problem: null },
      { data: null, problem: PROBLEM },
    ]),
    null,
  )
})

test("the panel of a query has no data before its first answer, and keeps it after a failed read", () => {
  assert.deepEqual(panelOf({ data: undefined, error: null }), { data: null, problem: null })
  assert.deepEqual(panelOf({ data: undefined, error: PROBLEM }), { data: null, problem: PROBLEM })
  assert.deepEqual(panelOf({ data: [1], error: null }), { data: [1], problem: null })
  assert.deepEqual(panelOf({ data: [1], error: PROBLEM }), { data: [1], problem: PROBLEM })
})
