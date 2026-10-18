import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { acceptBlocklist, readBlocklists, refreshBlocklist } from "../../../lib/api/blocklists.ts"
import * as session from "../../../lib/session/store.ts"
import { heldFetch, json, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }
const REPORT = { id: "tiny list", origin: "lists/tiny.txt", state: "ok" }
const CHECKSUM = "a".repeat(64)

afterEach(() => {
  session.clear()
})

function problem(status: number, type: string, title: string, detail?: string): Response {
  return new Response(JSON.stringify({ type, title, status, detail }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

test("readBlocklists sends GET /api/blocking/sources and gives the sources", async () => {
  const sources = [{ id: "hagezi-pro", serving: { rules: 120000 } }]
  const { calls, send } = stubFetch(() => json(sources))
  const result = await readBlocklists(undefined, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: sources, etag: undefined })
})

test("readBlocklists passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readBlocklists(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("readBlocklists gives the problem of a 503", async () => {
  const { send } = stubFetch(() => json({ type: "/problems/503", title: "No lists", status: 503 }, 503))
  const result = await readBlocklists(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})

test("refreshBlocklist sends POST to the path with the id encoded, the forgery token and no body", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(REPORT))
  const result = await refreshBlocklist("tiny list/2", send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/tiny%20list%2F2/refresh")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = new Headers(calls[0]?.init.headers)
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.has("idempotency-key"), false)
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: { kind: "done", source: REPORT }, etag: undefined })
})

test("acceptBlocklist sends POST with { checksum } and the forgery token, and gives done", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(REPORT))
  const result = await acceptBlocklist("tiny list", CHECKSUM, send)
  assert.equal(calls[0]?.url, "/api/blocking/sources/tiny%20list/accept")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { checksum: CHECKSUM })
  assert.deepEqual(result, { ok: true, data: { kind: "done", source: REPORT }, etag: undefined })
})

for (const [name, call] of [
  ["refreshBlocklist", (send: typeof fetch) => refreshBlocklist("tiny", send)],
  ["acceptBlocklist", (send: typeof fetch) => acceptBlocklist("tiny", CHECKSUM, send)],
] as const) {
  test(`${name} gives running with the detail of a 202`, async () => {
    const detail = "The pass goes on after 20 seconds"
    const { send } = stubFetch(() => problem(202, "/problems/pass-running", "The pass is running", detail))
    const result = await call(send)
    assert.deepEqual(result, { ok: true, data: { kind: "running", detail }, etag: undefined })
  })

  test(`${name} gives running with no detail when the 202 has none`, async () => {
    const { send } = stubFetch(() => problem(202, "/problems/pass-running", "The pass is running"))
    const result = await call(send)
    assert.deepEqual(result, { ok: true, data: { kind: "running" }, etag: undefined })
  })

  for (const [status, type, title] of [
    [400, "/problems/checksum-needed", "A checksum is needed"],
    [403, "/problems/forbidden", "Your role cannot do this"],
    [404, "/problems/not-found", "No source has this id"],
    [409, "/problems/pass-running", "A pass is running"],
    [409, "/problems/nothing-refused", "Nothing was refused"],
    [409, "/problems/another-body", "Another body was refused"],
    [409, "/problems/revision-moved", "The configuration changed"],
    [500, "/problems/pass-failed", "The pass failed"],
    [503, "/problems/blocking-not-running", "Blocking does not run"],
  ] as const) {
    test(`${name} gives the problem of a ${status} ${type}`, async () => {
      const { send } = stubFetch(() => problem(status, type, title))
      const result = await call(send)
      assert.ok(!result.ok)
      assert.equal(result.problem.status, status)
      assert.equal(result.problem.type, type)
      assert.equal(result.problem.title, title)
    })
  }
}
