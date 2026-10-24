import assert from "node:assert/strict"
import { test } from "node:test"

import { readSetup } from "../../../lib/api/setup.ts"
import { json, stubFetch } from "../../helpers.ts"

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
