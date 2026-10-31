import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { EMPTY_PANEL, mapOutcome, nextPanel, panelOf, pollFailure, stampRead } from "../../../lib/polling/panel.ts"

const PROBLEM: Problem = { type: "console/network", title: "No answer", status: 0 }
const OTHER: Problem = { type: "about:blank", title: "Busy", status: 503 }

test("a panel starts with no data and no problem", () => {
  assert.deepEqual(EMPTY_PANEL, { data: null, problem: null })
})

test("a read that works gives its data and clears the problem", () => {
  const failed = nextPanel(EMPTY_PANEL, { ok: false, problem: PROBLEM })
  assert.deepEqual(nextPanel(failed, { ok: true, data: 7 }), { data: 7, problem: null })
})

test("a failed first read gives the problem and no data", () => {
  assert.deepEqual(nextPanel(EMPTY_PANEL, { ok: false, problem: PROBLEM }), { data: null, problem: PROBLEM })
})

test("a failed later read keeps the last data with the problem", () => {
  const read = nextPanel(EMPTY_PANEL, { ok: true, data: [1, 2] })
  assert.deepEqual(nextPanel(read, { ok: false, problem: PROBLEM }), { data: [1, 2], problem: PROBLEM })
})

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

test("mapOutcome applies the function to the data of a read that worked", () => {
  assert.deepEqual(
    mapOutcome({ ok: true, data: 7 }, (n) => n * 2),
    { ok: true, data: 14 },
  )
})

test("mapOutcome keeps the problem of a failed read, and never calls the function", () => {
  const failure = mapOutcome({ ok: false, problem: PROBLEM }, (): number => {
    throw new Error("called")
  })
  assert.deepEqual(failure, { ok: false, problem: PROBLEM })
})

test("stampRead adds the time of the read to the data of a read that worked", () => {
  assert.deepEqual(
    stampRead({ ok: true, data: 7 }, () => 1234),
    { ok: true, data: { data: 7, at: 1234 } },
  )
})

test("stampRead keeps the problem of a failed read, and never asks for the time", () => {
  const failure = stampRead({ ok: false, problem: PROBLEM }, () => {
    throw new Error("called")
  })
  assert.deepEqual(failure, { ok: false, problem: PROBLEM })
})

test("the panel of a query has no data before its first answer, and keeps it after a failed read", () => {
  assert.deepEqual(panelOf({ data: undefined, error: null }), EMPTY_PANEL)
  assert.deepEqual(panelOf({ data: undefined, error: PROBLEM }), { data: null, problem: PROBLEM })
  assert.deepEqual(panelOf({ data: [1], error: null }), { data: [1], problem: null })
  assert.deepEqual(panelOf({ data: [1], error: PROBLEM }), { data: [1], problem: PROBLEM })
})
