import assert from "node:assert/strict"
import { test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { readSetup, setupQuery } from "../../../lib/api/setup.ts"
import { collectGarbage, json, problem, stalledFetch, stubFetch } from "../../helpers.ts"

test("readSetup sends GET /api/setup and gives the state", async () => {
  const { calls, send } = stubFetch(() => json({ needed: true, token_usable: false }))
  const result = await readSetup(undefined, send)
  assert.equal(calls[0]?.url, "/api/setup")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: { needed: true, token_usable: false }, etag: undefined })
})

test("readSetup drops a token_usable that is not a boolean", async () => {
  const { send } = stubFetch(() => json({ needed: false, token_usable: null }))
  assert.deepEqual(await readSetup(undefined, send), { ok: true, data: { needed: false }, etag: undefined })
})

test("readSetup refuses a body without a boolean needed", async () => {
  for (const body of [{}, { needed: "yes" }, null]) {
    const { send } = stubFetch(() => json(body))
    const result = await readSetup(undefined, send)
    assert.equal(result.ok, false)
  }
})

// A busy machine can collect garbage while the read waits for its deadline. The stub holds the
// Request as fetch does, so the deadline still stops the read.
test("readSetup stops at its deadline with a network problem, also after a collection of garbage", async () => {
  const { send } = stalledFetch()
  setTimeout(collectGarbage, 5)
  const result = await readSetup(undefined, send, 20)
  assert.equal(result.ok, false)
  if (!result.ok) assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

// The setup pages read it with no session, so a 401 is no ended session.
test("readSetup answers a 401 without running the 401 handler", async () => {
  let runs = 0
  setUnauthorizedHandler(() => {
    runs += 1
  })
  try {
    const { send } = stubFetch(() => problem(401, { type: "/problems/401", title: "Not logged in" }))
    const result = await readSetup(undefined, send)
    assert.equal(result.ok, false)
    assert.equal(runs, 0)
  } finally {
    setUnauthorizedHandler(null)
  }
})

test("the setup state reads under its key, and a failed read throws its problem", async () => {
  const { calls, send } = stubFetch(() => json({ needed: true }))
  const query = setupQuery(send)
  assert.deepEqual(query.queryKey, ["setup"])
  assert.deepEqual(await makeQueryClient().query(query), { needed: true })
  assert.equal(calls[0]?.url, "/api/setup")
  const failing = stubFetch(() => problem(500, { type: "about:blank", title: "Down" }))
  await assert.rejects(makeQueryClient().query(setupQuery(failing.send)), (error: { status: number }) => {
    return error.status === 500
  })
})
