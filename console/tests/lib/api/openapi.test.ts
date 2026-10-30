import assert from "node:assert/strict"
import { test } from "node:test"

import { readOpenApi } from "../../../lib/api/openapi.ts"
import { BAD_BODY_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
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
