import assert from "node:assert/strict"
import { test } from "node:test"

import { devicesQuery, readDevices } from "../../../lib/api/devices.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { followsSignal, heldFetch, json, stubFetch } from "../../helpers.ts"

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
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readDevices(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readDevices gives the problem of a 503", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/503", title: "Not ready", status: 503 }, 503))
  const result = await readDevices(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})

// The devices are the file clients.toml, so the query holds the tag of the read with the policy.
test("the query of the devices reads under the key of clients.toml, and keeps the tag", async () => {
  const answer = { clients: [], groups: [] }
  const { send } = stubFetch(() => json(answer, 200, { etag: '"r7"' }))
  const query = devicesQuery(send)
  assert.deepEqual(query.queryKey, ["settings", "clients"])
  const client = makeQueryClient()
  assert.deepEqual(await client.query(query), answer)
  assert.deepEqual(client.getQueryData(query.queryKey), { settings: answer, etag: '"r7"' })
})

test("a failed read of the devices throws its problem", async () => {
  const { send } = stubFetch(() => json({ type: "about:blank", title: "Not ready", status: 503 }, 503))
  await assert.rejects(makeQueryClient().query(devicesQuery(send)), (error: { status: number }) => error.status === 503)
})
