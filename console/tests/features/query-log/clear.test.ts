import assert from "node:assert/strict"
import { test } from "node:test"

import { consoleProblem, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { clearedPhrases, clearWords, readsAgain, STILL_CLEARING_TYPE } from "../../../features/query-log/clear.ts"

test("clearWords gives the words of each column", () => {
  assert.deepEqual(clearWords("name"), {
    item: "queries.clear.names",
    question: "queries.clear.namesQuestion",
    description: "queries.clear.namesDescription",
    purge: "queries.clear.namesPurge",
    button: "queries.clear.namesButton",
  })
  assert.equal(clearWords("client").question, "queries.clear.devicesQuestion")
})

test("clearedPhrases counts the rows, and adds a line only for rows that still hold the value", () => {
  assert.deepEqual(clearedPhrases({ column: "name", rows: 1204, still_carried: 0 }), {
    message: { key: "queries.clear.namesDone", values: { count: 1204 } },
    still: null,
  })
  assert.deepEqual(clearedPhrases({ column: "client", rows: 3, still_carried: 2 }), {
    message: { key: "queries.clear.devicesDone", values: { count: 3 } },
    still: { key: "queries.clear.devicesStill", values: { count: 2 } },
  })
})

test("readsAgain reads the rows after a clear and after a failure of the server, not after a refusal", () => {
  const problem = (status: number) => ({ type: "about:blank", title: "", status })
  assert.equal(readsAgain(null), true)
  assert.equal(readsAgain(problem(503)), true)
  assert.equal(readsAgain(problem(500)), true)
  assert.equal(readsAgain(consoleProblem(NETWORK_PROBLEM_TYPE, "offline")), true)
  assert.equal(readsAgain(problem(403)), false)
  assert.equal(readsAgain(problem(400)), false)
  assert.equal(readsAgain({ type: STILL_CLEARING_TYPE, title: "", status: 503 }), false)
})
