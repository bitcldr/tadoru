// 07-server-state.md, "The test helpers of fetch" (ADR-046). request of lib/api/client.ts calls
// fetch(path, init), and the client of Hey API calls fetch(request). The stubs keep the same call
// for each form, so the tests of the route functions do not change when a route moves.
import assert from "node:assert/strict"
import { test } from "node:test"
import { setTimeout as tick } from "node:timers/promises"
import { setFlagsFromString } from "node:v8"
import { runInNewContext } from "node:vm"

import { request } from "../lib/api/client.ts"
import { createClient } from "../lib/api/gen/client/index.ts"
import { type Call, followsSignal, headersOf, heldFetch, json, stubFetch } from "./helpers.ts"

const ORIGIN = "http://console.invalid"

type Case = {
  name: string
  method: "GET" | "POST" | "PUT" | "DELETE"
  path: string
  query?: Record<string, string>
  json?: unknown
  text?: string
  ifMatch?: string
}

const CASES: Case[] = [
  { name: "a read with a query", method: "GET", path: "/api/queries", query: { from: "3", client: "laptop" } },
  { name: "a JSON body with a tag", method: "POST", path: "/api/cache/flush", json: { purge: true }, ifMatch: '"7.1"' },
  { name: "a text body", method: "PUT", path: "/api/zones/example.com/file", text: "@ 300 IN A 192.0.2.1\n" },
  { name: "no body", method: "DELETE", path: "/api/tokens/4" },
]

// The call as request of today sends it.
async function byRequest(item: Case): Promise<Call | undefined> {
  const { calls, send } = stubFetch(() => json({}))
  const path = item.query ? `${item.path}?${new URLSearchParams(item.query)}` : item.path
  const payload = item.text === undefined ? { body: item.json } : { text: item.text }
  await request(item.method, path, { ...payload, ifMatch: item.ifMatch }, send)
  return calls[0]
}

// The same call as the client of Hey API sends it.
async function byClient(item: Case): Promise<Call | undefined> {
  const { calls, send } = stubFetch(() => json({}))
  const client = createClient({ baseUrl: ORIGIN, fetch: send })
  const headers: Record<string, string> = { accept: "application/json" }
  if (item.ifMatch) headers["if-match"] = item.ifMatch
  if (item.text !== undefined) headers["content-type"] = "text/plain; charset=utf-8"
  await client.request({
    method: item.method,
    url: item.path,
    query: item.query,
    headers,
    body: item.text ?? item.json,
    ...(item.text === undefined ? {} : { bodySerializer: null }),
  })
  return calls[0]
}

function shapeOf(call: Call | undefined) {
  assert.ok(call, "fetch was not called")
  const headers = [...headersOf(call).entries()].sort()
  return { url: call.url, method: call.init.method, headers, body: call.init.body }
}

for (const item of CASES) {
  test(`the stubs keep the same call for both forms: ${item.name}`, async () => {
    const before = shapeOf(await byRequest(item))
    assert.deepEqual(shapeOf(await byClient(item)), before)
    assert.ok(!before.url.startsWith(ORIGIN))
  })
}

test("a JSON body of a Request reads back with JSON.parse", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await send(new Request(`${ORIGIN}/api/cache/flush`, { method: "POST", body: JSON.stringify({ purge: true }) }))
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { purge: true })
})

test("a call of the first form shows in calls in the same tick", () => {
  const { calls, send } = heldFetch()
  void send("/api/health", { method: "GET" })
  assert.equal(calls[0]?.url, "/api/health")
})

test("nextCall waits for a Request and gives each call once, in order", async () => {
  const { send, nextCall, answer } = heldFetch()
  const first = nextCall()
  const second = nextCall()
  void send(new Request(`${ORIGIN}/api/one`, { method: "POST", body: "1" }))
  void send(new Request(`${ORIGIN}/api/two?x=1`))
  assert.deepEqual([(await first).url, (await first).init.body], ["/api/one", "1"])
  assert.deepEqual([(await second).url, (await second).init.body], ["/api/two?x=1", undefined])
  answer(json({}))
})

test("calls of both forms keep their order behind a Request in the queue", async () => {
  const { calls, send, nextCall } = heldFetch()
  void send(new Request(`${ORIGIN}/a`, { method: "POST", body: "1" }))
  void send("/b", {})
  assert.equal(calls.length, 0)
  assert.equal((await nextCall()).url, "/a")
  assert.equal((await nextCall()).url, "/b")
})

test("nextCall gives a call that is already in calls once", async () => {
  const { calls, send, nextCall } = heldFetch()
  void send("/a", {})
  void send("/b", {})
  assert.equal(calls.length, 2)
  assert.equal((await nextCall()).url, "/a")
  assert.equal((await nextCall()).url, "/b")
})

test("stubFetch answers a Request only after its body is in calls", async () => {
  const { calls, send } = stubFetch(() => {
    assert.equal(calls[0]?.init.body, "1")
    return json({})
  })
  await send(new Request(`${ORIGIN}/a`, { method: "POST", body: "1" }))
  assert.equal(calls.length, 1)
})

test("a body that fails rejects its send, and the stub keeps later calls", async () => {
  const unhandled: unknown[] = []
  const onUnhandled = (reason: unknown) => unhandled.push(reason)
  process.on("unhandledRejection", onUnhandled)
  try {
    const { calls, send } = stubFetch(() => json({}))
    const body = new ReadableStream({
      pull(controller) {
        controller.error(new Error("the body broke"))
      },
    })
    const broken = new Request(`${ORIGIN}/a`, { method: "POST", body, duplex: "half" } as RequestInit)
    await assert.rejects(send(broken), /the body broke/)
    await send("/x", {})
    assert.deepEqual(
      calls.map((call) => call.url),
      ["/x"],
    )
    await tick(0)
    assert.deepEqual(unhandled, [])
  } finally {
    process.off("unhandledRejection", onUnhandled)
  }
})

// The signal of a Request follows the signal of the call only while the
// Request lives. The stub keeps the Request, so a collection of garbage does
// not cut the two signals apart.
test("followsSignal holds after a collection of garbage", async () => {
  setFlagsFromString("--expose-gc")
  const collect = runInNewContext("gc") as () => void
  const controller = new AbortController()
  const { calls, send } = stubFetch(() => json({}))
  await send(new Request(`${ORIGIN}/a`, { signal: controller.signal }))
  await tick(0)
  collect()
  await tick(0)
  collect()
  assert.equal(followsSignal(calls[0], controller), true)
})

test("followsSignal holds for both forms and fails for a call with another signal", async () => {
  const plain = new AbortController()
  const held = heldFetch()
  void held.send("/api/health", { signal: plain.signal })
  assert.equal(followsSignal(held.calls[0], plain), true)

  const derived = new AbortController()
  const viaClient = heldFetch()
  void createClient({ baseUrl: ORIGIN, fetch: viaClient.send }).get({ url: "/api/health", signal: derived.signal })
  const call = await viaClient.nextCall()
  assert.notEqual(call.init.signal, derived.signal)
  assert.equal(followsSignal(call, derived), true)

  const other = heldFetch()
  void other.send(new Request(`${ORIGIN}/api/health`, { signal: new AbortController().signal }))
  assert.equal(followsSignal(await other.nextCall(), new AbortController()), false)
  assert.equal(followsSignal(undefined, new AbortController()), false)
})
