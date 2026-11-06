// 07-server-state.md, "The test helpers of fetch" (ADR-046). The client of Hey API calls
// fetch(request), and the stubs keep the path, the headers, the body and the signal of each call.
import assert from "node:assert/strict"
import { test } from "node:test"
import { setTimeout as tick } from "node:timers/promises"

import { createClient } from "../lib/api/gen/client/index.ts"
import {
  type Call,
  collectGarbage,
  followsSignal,
  headersOf,
  heldFetch,
  json,
  stalledFetch,
  stubFetch,
  wordsTable,
} from "./helpers.ts"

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

// The call as the client of Hey API sends it.
async function byClient(item: Case): Promise<Call | undefined> {
  const { calls, send } = stubFetch(() => json({}))
  const client = createClient({ baseUrl: ORIGIN, fetch: send })
  const headers: Record<string, string> = {}
  if (item.ifMatch) headers["if-match"] = item.ifMatch
  if (item.json !== undefined) headers["content-type"] = "application/json"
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

for (const item of CASES) {
  test(`the stub keeps the path, the query, the headers and the body of a call: ${item.name}`, async () => {
    const call = await byClient(item)
    assert.ok(call, "fetch was not called")
    const query = item.query ? `?${new URLSearchParams(item.query)}` : ""
    assert.equal(call.url, item.path + query)
    assert.equal(call.init.method, item.method)
    assert.equal(headersOf(call).get("if-match"), item.ifMatch ?? null)
    const body = item.text ?? (item.json === undefined ? undefined : JSON.stringify(item.json))
    assert.equal(call.init.body, body)
  })
}

test("a JSON body of a Request reads back with JSON.parse", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await send(new Request(`${ORIGIN}/api/cache/flush`, { method: "POST", body: JSON.stringify({ purge: true }) }))
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { purge: true })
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

test("nextCall gives a call that is already in calls once", async () => {
  const { calls, send, nextCall } = stubFetch(() => json({}))
  await send(new Request(`${ORIGIN}/a`))
  await send(new Request(`${ORIGIN}/b`))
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
    await send(new Request(`${ORIGIN}/x`))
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
  const controller = new AbortController()
  const { calls, send } = stubFetch(() => json({}))
  await send(new Request(`${ORIGIN}/a`, { signal: controller.signal }))
  await tick(0)
  collectGarbage()
  await tick(0)
  collectGarbage()
  assert.equal(followsSignal(calls[0], controller), true)
})

// Nothing but the stub holds the Request while the test waits for the deadline. A collection of
// garbage in that wait must not stop the abort, or the test waits forever.
test("stalledFetch rejects with the reason of the signal, also after a collection of garbage", async () => {
  const { calls, send } = stalledFetch()
  setTimeout(collectGarbage, 5)
  await assert.rejects(send(new Request(`${ORIGIN}/a`, { signal: AbortSignal.timeout(20) })), {
    name: "TimeoutError",
  })
  assert.deepEqual(
    calls.map((call) => call.url),
    ["/a"],
  )
})

test("stalledFetch rejects at once a call whose signal was aborted before", async () => {
  const controller = new AbortController()
  controller.abort(new Error("stopped before"))
  await assert.rejects(stalledFetch().send(new Request(`${ORIGIN}/a`, { signal: controller.signal })), /stopped before/)
})

test("followsSignal holds for a call of the client and fails for a call with another signal", async () => {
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

test("wordsTable reads every table of its section, with no header or separator row", () => {
  const doc = [
    "# A feature",
    "",
    "### Words on the screen",
    "",
    "| Key     | Text  |",
    "| ------- | ----- |",
    "| `a.one` | One   |",
    "",
    "The long words:",
    "",
    "| Key     | Text                      |",
    "| ------- | ------------------------- |",
    "| `a.two` | Two, and a longer line. |",
    "",
    "## Tasks",
    "",
    "| `a.three` | Not words |",
  ].join("\n")
  assert.deepEqual(wordsTable("unused.md", doc), [
    ["a.one", "One"],
    ["a.two", "Two, and a longer line."],
  ])
})

// A text with a pipe writes it as \| in its cell, also inside a code span, so
// only a bare pipe ends a cell.
test("wordsTable reads an escaped pipe as part of the text", () => {
  const doc = [
    "### Words on the screen",
    "",
    "| Key     | Text                       |",
    "| ------- | -------------------------- |",
    "| `a.one` | A rule such as \\|\\|ads^. |",
    "| `a.two` | The line `@@\\|\\|good^`.  |",
    "",
    "## Tasks",
  ].join("\n")
  assert.deepEqual(wordsTable("unused.md", doc), [
    ["a.one", "A rule such as ||ads^."],
    ["a.two", "The line @@||good^."],
  ])
})
