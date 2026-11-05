import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { changeDevices, checkDevices, devicesQuery, readDevices } from "../../../lib/api/devices.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

afterEach(() => {
  session.clear()
})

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

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }
const GUARD = { ifMatch: '"41.0123"', idempotencyKey: "key-1" }
// Both lists of clients.toml, as file of the read gives them: a key that an entry leaves out is null.
const BODY = {
  client: [{ name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: null, arrived_on: null }],
  group: [{ name: "kids", sources: ["ours"], blocking: null, block: ["games.example.net"], allow: null }],
}

const WRITES = [
  ["changeDevices", changeDevices, "PATCH", "/api/clients", { revision: 42, command: "c-1" }],
  ["checkDevices", checkDevices, "POST", "/api/clients/check", { revision: 41, unchanged: false }],
] as const

for (const [name, write, method, path, answer] of WRITES) {
  test(`${name} sends ${method} ${path} with the forgery token, If-Match, Idempotency-Key and the lists`, async () => {
    session.set(OPERATOR)
    const { calls, send } = stubFetch(() => json(answer))
    const result = await write(BODY, GUARD, send)
    assert.equal(calls[0]?.url, path)
    assert.equal(calls[0]?.init.method, method)
    const headers = headersOf(calls[0])
    assert.equal(headers.get("x-csrf-token"), "token-1")
    assert.equal(headers.get("if-match"), '"41.0123"')
    assert.equal(headers.get("idempotency-key"), "key-1")
    assert.equal(headers.get("content-type"), "application/json")
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), BODY)
    assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
  })

  test(`${name} sends one list alone where the body holds one`, async () => {
    session.set(OPERATOR)
    const { calls, send } = stubFetch(() => json(answer))
    await write({ group: BODY.group }, GUARD, send)
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { group: BODY.group })
  })

  test(`${name} passes the signal of its guard to fetch`, async () => {
    const { nextCall, send } = heldFetch()
    const controller = new AbortController()
    void write(BODY, { ...GUARD, signal: controller.signal }, send)
    assert.ok(followsSignal(await nextCall(), controller))
  })

  // The server answers a stale If-Match with 409 stale-revision, and never with 412.
  test(`${name} gives the problem of a 409 stale-revision`, async () => {
    session.set(OPERATOR)
    const { send } = stubFetch(() => problem(409, { type: "/problems/stale-revision", title: "Stale" }))
    const result = await write(BODY, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 409)
    assert.equal(result.problem.type, "/problems/stale-revision")
  })

  test(`${name} gives the refusal of a 422 with its file and setting`, async () => {
    session.set(OPERATOR)
    const refusal = {
      type: "/problems/invalid-setting",
      title: "Invalid",
      file: "/srv/tadoru/config/clients.toml",
      setting: "group.kids.sources",
      line: 7,
    }
    const { send } = stubFetch(() => problem(422, refusal))
    const result = await write(BODY, GUARD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, 422)
    assert.equal(result.problem.setting, "group.kids.sources")
    assert.equal(result.problem.file, "/srv/tadoru/config/clients.toml")
  })
}
