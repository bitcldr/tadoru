import assert from "node:assert/strict"
import { test } from "node:test"

import { readDevices } from "../../../lib/api/devices.ts"
import { heldFetch, json, stubFetch } from "../../helpers.ts"

test("readDevices sends GET /api/clients and gives the clients and the groups", async () => {
  const answer = {
    clients: [{ name: "kids-tablet", group: "kids" }],
    groups: [{ name: "kids", blocking: true, allows: 0, blocks: 0, sources: "all", resolved_sources: [] }],
  }
  const { calls, send } = stubFetch(() => json(answer))
  const result = await readDevices(undefined, send)
  assert.equal(calls[0]?.url, "/api/clients")
  assert.equal(calls[0]?.init.method, "GET")
  assert.ok(result.ok)
  assert.deepEqual(result.data, answer)
})

test("readDevices passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readDevices(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("readDevices gives the problem of a 503", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/503", title: "Not ready", status: 503 }, 503))
  const result = await readDevices(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})
