// A save of a zone whose outcome stays unknown: features/zones/unknown-outcome.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import { hasWords, outcomeAfter } from "../../../features/zones/unknown-outcome.ts"

const failed = (status: number) => ({
  kind: "failed" as const,
  problem: { type: "/problems/x", title: "x", status },
})

test("a later answer that says nothing of the change leaves the outcome unknown, and a first one does not", () => {
  for (const status of [0, 401, 403, 408, 429, 500, 503]) {
    const { problem } = failed(status)
    assert.deepEqual(outcomeAfter(failed(status), true), { kind: "unknown", problem })
    assert.deepEqual(outcomeAfter({ ...failed(status), afterNoAnswer: true }, false), { kind: "unknown", problem })
    assert.deepEqual(outcomeAfter(failed(status), false), failed(status))
  }
  for (const status of [400, 404, 409]) assert.equal(outcomeAfter(failed(status), true).kind, "failed")
  const refused = { kind: "refused" as const, problem: failed(422).problem, replay: false }
  assert.deepEqual(outcomeAfter(refused, true), refused)
})

test("a network fault and an unfinished change have no words of their own", () => {
  assert.deepEqual(
    [0, 409, 401, 403, 408, 429, 500].map((status) => hasWords(failed(status).problem)),
    [false, false, true, true, true, true, true],
  )
})
