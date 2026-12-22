import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { browseCache, findCachedNames, flushCache } from "../../../lib/api/cache.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, followsSignal, heldFetch, json, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }

const FLUSHED = { flushed: { answers: 3, tailored: 0, delegations: 1, links: 0, spans: 0 } }

afterEach(() => {
  session.clear()
})

function problem(status: number, type: string, title: string): Response {
  return new Response(JSON.stringify({ type, title, status }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

function bodyOf(call: Call | undefined): unknown {
  assert.ok(call, "fetch was not called")
  return JSON.parse(String(call.init.body))
}

test("browseCache sends GET /api/cache with name, after and limit, and gives the view", async () => {
  const view = { name: "example.com.", entries: [], below: [], tailored: [], names_hidden: false }
  const { calls, send } = stubFetch(() => json(view))
  const result = await browseCache({ name: "example.com.", after: "mail", limit: 50 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/cache?name=example.com.&after=mail&limit=50")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: view, etag: undefined })
})

test("browseCache sends the order of the labels", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await browseCache({ name: ".", order: "most-names", limit: 1000 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/cache?name=.&limit=1000&order=most-names")
})

test("findCachedNames sends GET /api/cache/names with each part that it gets", async () => {
  const found = { names: [], more: null, total: 0, failed: 0, stale: 0, names_hidden: false }
  const { calls, send } = stubFetch(() => json(found))
  const result = await findCachedNames({ text: "news", state: "failed", after: "a.example." }, undefined, send)
  await findCachedNames({}, undefined, send)
  assert.equal(calls[0]?.url, "/api/cache/names?text=news&state=failed&after=a.example.")
  assert.equal(calls[1]?.url, "/api/cache/names")
  assert.deepEqual(result, { ok: true, data: found, etag: undefined })
})

test("browseCache leaves out the parameters it does not get", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await browseCache({ name: "example.com." }, undefined, send)
  await browseCache({}, undefined, send)
  assert.equal(calls[0]?.url, "/api/cache?name=example.com.")
  assert.equal(calls[1]?.url, "/api/cache")
})

test("browseCache passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void browseCache({ name: "." }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("flushCache of one name sends { name } with the forgery token", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(FLUSHED))
  const result = await flushCache({ kind: "name", name: "example.com." }, send)
  assert.equal(calls[0]?.url, "/api/cache/flush")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), { name: "example.com." })
  assert.deepEqual(result, { ok: true, data: FLUSHED, etag: undefined })
})

test("flushCache below a name sends { name, below: true }", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(FLUSHED))
  await flushCache({ kind: "below", name: "example.com." }, send)
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), { name: "example.com.", below: true })
})

test("flushCache of everything sends { all: true } and no name", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(FLUSHED))
  await flushCache({ kind: "all" }, send)
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), { all: true })
})

test("flushCache sends no Idempotency-Key, because the server takes none", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(FLUSHED))
  await flushCache({ kind: "all" }, send)
  assert.equal(new Headers(calls[0]?.init.headers).has("idempotency-key"), false)
})

test("flushCache gives the problem of a 429", async () => {
  const { send } = stubFetch(() => problem(429, "/problems/busy", "A flush runs"))
  const result = await flushCache({ kind: "all" }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 429)
  assert.equal(result.problem.title, "A flush runs")
})

test("flushCache gives the problem of a 500 of type snapshot-not-removed", async () => {
  const { send } = stubFetch(() => problem(500, "/problems/snapshot-not-removed", "Snapshot not removed"))
  const result = await flushCache({ kind: "name", name: "example.com." }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 500)
  assert.equal(result.problem.type, "/problems/snapshot-not-removed")
})

test("browseCache gives the problem of a 429", async () => {
  const { send } = stubFetch(() => problem(429, "/problems/busy", "A browse runs"))
  const result = await browseCache({ name: "." }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 429)
})
