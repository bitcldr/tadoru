import assert from "node:assert/strict"
import { test } from "node:test"

import { readHealth } from "../../../lib/api/health.ts"
import { heldFetch, json, stubFetch } from "../../helpers.ts"

const HEALTH = { live: true, revision: 7, listen: ["0.0.0.0:53"], upstreams: [] }

test("readHealth sends GET /api/health and gives the data of the answer", async () => {
  const { calls, send } = stubFetch(() => json(HEALTH))
  const result = await readHealth(undefined, send)
  assert.equal(calls[0]?.url, "/api/health")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: HEALTH, etag: undefined })
})

test("readHealth passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readHealth(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("readHealth gives the problem of the server", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/500", title: "Broken", status: 500 }, 500))
  const result = await readHealth(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 500)
})
