import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { keys } from "../../../lib/api/keys.ts"
import { followSession, readOpenApi } from "../../../lib/api/openapi.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { readSession } from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"
import { json, stubFetch } from "../../helpers.ts"

test("readOpenApi reads GET /api/openapi.json and gives the schema", async () => {
  const { calls, send } = stubFetch(() => json({ info: { version: "1" }, paths: {} }))
  const result = await readOpenApi(send)
  assert.deepEqual(
    calls.map((call) => [call.url, call.init.method]),
    [["/api/openapi.json", "GET"]],
  )
  assert.deepEqual(result, { ok: true, data: { info: { version: "1" }, paths: {} }, etag: undefined })
})

test("readOpenApi gives the problem when the server refuses", async () => {
  const send: typeof fetch = async () => new Response("", { status: 503, statusText: "Service Unavailable" })
  const result = await readOpenApi(send)
  assert.equal(result.ok, false)
  if (!result.ok) assert.equal(result.problem.status, 503)
})

test("readOpenApi gives a problem for a body that is not a JSON object", async () => {
  for (const body of ["null", '"text"', "[]", "1"]) {
    const send: typeof fetch = async () => new Response(body, { headers: { "content-type": "application/json" } })
    const result = await readOpenApi(send)
    assert.equal(result.ok, false, body)
    if (!result.ok) {
      assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE, body)
      assert.equal(result.problem.status, 0, body)
    }
  }
})

test("readOpenApi gives a problem for a text body", async () => {
  const send: typeof fetch = async () => new Response("<html></html>", { headers: { "content-type": "text/html" } })
  const result = await readOpenApi(send)
  assert.equal(result.ok, false)
})

afterEach(() => session.clear())

const pause = () => new Promise((resolve) => setTimeout(resolve, 10))

// A session that comes back with no login, after a reload or "Try again", reads the document again
// when its read at load failed (07-server-state.md, "The contract").
test("a session that becomes active reads the document again after a failed read", async () => {
  const client = makeQueryClient()
  let reads = 0
  const contract = new QueryObserver(client, {
    queryKey: keys.openapi,
    queryFn: async () => {
      reads += 1
      if (reads === 1) throw consoleProblem(NETWORK_PROBLEM_TYPE, "no answer")
      return { info: { version: "1" } }
    },
    staleTime: Infinity,
  })
  const stop = contract.subscribe(() => undefined)
  const unfollow = followSession(client)
  await pause()
  assert.equal(contract.getCurrentResult().status, "error")

  const user = { id: "1", user: "ada", role: "admin", csrf: "token-1" }
  await readSession(client, stubFetch(() => json(user)).send)
  await pause()

  assert.equal(reads, 2)
  assert.equal(contract.getCurrentResult().status, "success")
  unfollow()
  stop()
})

test("a session that becomes active does not read a document that is there", async () => {
  const client = makeQueryClient()
  let reads = 0
  const contract = new QueryObserver(client, {
    queryKey: keys.openapi,
    queryFn: async () => ++reads,
    staleTime: Infinity,
  })
  const stop = contract.subscribe(() => undefined)
  const unfollow = followSession(client)
  await pause()
  session.set({ identity: { id: "1", user: "ada", role: "admin" }, csrf: "token-1" })
  await pause()
  assert.equal(reads, 1)
  unfollow()
  stop()
})
