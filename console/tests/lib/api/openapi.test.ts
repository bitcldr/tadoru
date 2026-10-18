import assert from "node:assert/strict"
import { test } from "node:test"

import { readOpenApi } from "../../../lib/api/openapi.ts"

test("readOpenApi reads GET /api/openapi.json and gives the schema", async () => {
  const calls: { url: string; method: string | undefined }[] = []
  const send: typeof fetch = async (input, init) => {
    calls.push({ url: String(input), method: init?.method })
    return new Response(JSON.stringify({ info: { version: "1" }, paths: {} }), {
      headers: { "content-type": "application/json" },
    })
  }
  const result = await readOpenApi(send)
  assert.deepEqual(calls, [{ url: "/api/openapi.json", method: "GET" }])
  assert.deepEqual(result, { ok: true, data: { info: { version: "1" }, paths: {} }, etag: undefined })
})

test("readOpenApi gives the problem when the server refuses", async () => {
  const send: typeof fetch = async () => new Response("", { status: 503, statusText: "Service Unavailable" })
  const result = await readOpenApi(send)
  assert.equal(result.ok, false)
  if (!result.ok) assert.equal(result.problem.status, 503)
})
