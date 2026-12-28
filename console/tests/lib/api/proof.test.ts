import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { proofOf, refusesProof } from "../../../lib/api/proof.ts"

const refusal = (status: number, type: string, setting?: string): Problem => ({
  type,
  title: "No",
  status,
  ...(setting === undefined ? {} : { setting }),
})

test("the proof holds the password as it was typed, with the code where there is one", () => {
  assert.deepEqual(proofOf(" a pass word ", ""), { proof: { password: " a pass word " } })
  assert.deepEqual(proofOf(" a pass word ", "123456"), { proof: { password: " a pass word ", code: "123456" } })
  // The server checks each proof that comes, so an empty password gives none, also with a code.
  assert.deepEqual(proofOf("", ""), {})
  assert.deepEqual(proofOf("", "123456"), {})
})

test("a refusal of the proof is a 401 or a 403 that names it, and nothing else", () => {
  assert.equal(refusesProof(refusal(401, "/problems/unauthenticated", "proof")), true)
  assert.equal(refusesProof(refusal(403, "/problems/proof-needed", "proof")), true)
  // An ended session, or an account that changed during the check.
  assert.equal(refusesProof(refusal(401, "/problems/unauthenticated")), false)
  // An API token.
  assert.equal(refusesProof(refusal(403, "/problems/proof-needed")), false)
  assert.equal(refusesProof(refusal(401, "/problems/unauthenticated", "label")), false)
  assert.equal(refusesProof(refusal(422, "/problems/invalid-account", "proof")), false)
  assert.equal(refusesProof(refusal(429, "/problems/too-many-attempts")), false)
  assert.equal(refusesProof(refusal(503, "/problems/busy")), false)
})
