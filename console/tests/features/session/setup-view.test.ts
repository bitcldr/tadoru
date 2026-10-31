import assert from "node:assert/strict"
import { test } from "node:test"

import { consoleProblem, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { setupView } from "../../../features/session/setup-view.ts"

const ok = (data: { needed: boolean; token_usable?: boolean }) => ({ ok: true as const, data, etag: undefined })

test("setupView follows the answer of GET /api/setup", () => {
  assert.equal(setupView(undefined), "reading")
  assert.equal(setupView({ ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, "down") }), "unknown")
  assert.equal(setupView(ok({ needed: false })), "done")
  assert.equal(setupView(ok({ needed: true, token_usable: true })), "needed")
  assert.equal(setupView(ok({ needed: true })), "needed")
  assert.equal(setupView(ok({ needed: true, token_usable: false })), "new-token")
})
