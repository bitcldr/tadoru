import assert from "node:assert/strict"
import { test } from "node:test"

import { SUPPORTED_CONTRACT } from "../../../lib/api/contract.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "../../../lib/api/problem.ts"
import { contractMessage } from "../../../lib/feedback/contract-message.ts"

// A stub of i18next that gives the key and its values, so a test sees which
// message was chosen.
function t(key: string, options?: Record<string, unknown>): string {
  return options ? `${key} ${JSON.stringify(options)}` : key
}

test("contractMessage shows nothing while the schema loads", () => {
  assert.equal(contractMessage({ kind: "loading" }, t), null)
})

test("contractMessage shows nothing when the contract matches", () => {
  assert.equal(contractMessage({ kind: "ready", spec: { info: { version: SUPPORTED_CONTRACT } } }, t), null)
})

test("contractMessage names both numbers on a mismatch", () => {
  const text = contractMessage({ kind: "ready", spec: { info: { version: "1" } } }, t)
  assert.equal(text, `contract.mismatch ${JSON.stringify({ supported: SUPPORTED_CONTRACT, actual: "1" })}`)
})

test("contractMessage says that the server sends no contract number", () => {
  const text = contractMessage({ kind: "ready", spec: {} }, t)
  assert.equal(text, `contract.missing ${JSON.stringify({ supported: SUPPORTED_CONTRACT })}`)
})

test("contractMessage says that the schema cannot be read", () => {
  const problem = consoleProblem(BAD_BODY_PROBLEM_TYPE, "bad JSON")
  assert.equal(contractMessage({ kind: "error", problem }, t), "contract.unreadable")
})
