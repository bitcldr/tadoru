import assert from "node:assert/strict"
import { test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { readSetup } from "../../../lib/api/setup.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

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

test("readSetup stops at its deadline with a network problem", async () => {
  const send = ((request: Request) =>
    new Promise<Response>((_resolve, reject) => {
      request.signal.addEventListener("abort", () => reject(new Error("the read took too long")))
    })) as typeof fetch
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
