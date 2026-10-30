import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { afterEach, test } from "node:test"

import { request, setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, heldFetch, json, ROOT, sourceFiles, stubFetch } from "../../helpers.ts"

function headersOf(call: Call | undefined): Headers {
  assert.ok(call, "fetch was not called")
  return new Headers(call.init.headers)
}

const ADMIN = { id: "1", user: "ada", role: "admin" as const }

afterEach(() => {
  session.clear()
  setUnauthorizedHandler(null)
})

test("a read sends Accept: application/json and no forgery token", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ status: "ok" }))
  const result = await request("GET", "/api/health", {}, send)
  assert.deepEqual(result, { ok: true, data: { status: "ok" }, etag: undefined })
  assert.equal(calls[0]?.url, "/api/health")
  assert.equal(calls[0]?.init.method, "GET")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("accept"), "application/json")
  assert.equal(headers.has("x-csrf-token"), false)
})

test("the accept option takes the place of application/json", async () => {
  const { calls, send } = stubFetch(() => new Response("a = 1", { headers: { "content-type": "text/plain" } }))
  const result = await request("GET", "/api/config", { accept: "text/plain" }, send)
  assert.deepEqual(result, { ok: true, data: "a = 1", etag: undefined })
  assert.equal(headersOf(calls[0]).get("accept"), "text/plain")
})

test("a change sends x-csrf-token from the store, and the body as JSON", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const result = await request("POST", "/api/cache/flush", { body: { all: true } }, send)
  assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.equal(calls[0]?.init.body, JSON.stringify({ all: true }))
})

test("a change without a token in the store sends no x-csrf-token", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await request("POST", "/api/session", { body: { user: "ada", password: "x" } }, send)
  assert.equal(headersOf(calls[0]).has("x-csrf-token"), false)
})

test("a change sends If-Match and Idempotency-Key if the caller gives them", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({}))
  await request("PATCH", "/api/config", { body: {}, ifMatch: '"rev-7"', idempotencyKey: "key-1" }, send)
  const headers = headersOf(calls[0])
  assert.equal(headers.get("if-match"), '"rev-7"')
  assert.equal(headers.get("idempotency-key"), "key-1")
})

test("a change without them sends no If-Match and no Idempotency-Key", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await request("DELETE", "/api/session", {}, send)
  const headers = headersOf(calls[0])
  assert.equal(headers.has("if-match"), false)
  assert.equal(headers.has("idempotency-key"), false)
  assert.equal(headers.has("content-type"), false)
})

test("an empty ETag comes back as no etag", async () => {
  const { send } = stubFetch(() => json({ a: 1 }, 200, { etag: "" }))
  const result = await request("GET", "/api/x", {}, send)
  assert.deepEqual(result, { ok: true, data: { a: 1 }, etag: undefined })
})

test("the ETag of an answer comes back as etag", async () => {
  const { send } = stubFetch(() => json({ a: 1 }, 200, { etag: '"rev-8"' }))
  const result = await request("GET", "/api/config", {}, send)
  assert.deepEqual(result, { ok: true, data: { a: 1 }, etag: '"rev-8"' })
})

test("a failure answers the problem document of the server", async () => {
  const document = { type: "auth/forbidden", title: "Forbidden", status: 403 }
  const { send } = stubFetch(
    () =>
      new Response(JSON.stringify(document), { status: 403, headers: { "content-type": "application/problem+json" } }),
  )
  assert.deepEqual(await request("GET", "/api/accounts", {}, send), { ok: false, problem: document })
})

test("a 401 runs the registered handler once and answers the problem", async () => {
  let runs = 0
  setUnauthorizedHandler(() => {
    runs += 1
  })
  const { send } = stubFetch(() => new Response(null, { status: 401, statusText: "Unauthorized" }))
  const result = await request("GET", "/api/stats", {}, send)
  assert.equal(runs, 1)
  assert.deepEqual(result, { ok: false, problem: { type: "about:blank", title: "Unauthorized", status: 401 } })
})

// A request that was sent under an older session can answer 401 after a
// newer login. That 401 is about the old session, so the new one stays.
test("a 401 to a request sent before a newer login does not clear the newer session", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const held = heldFetch()
  const late = request("GET", "/api/stats", {}, held.send)
  session.clear()
  session.set({ identity: { id: "2", user: "bob", role: "viewer" }, csrf: "token-2" })
  held.answer(new Response(null, { status: 401 }))
  await late
  assert.deepEqual(session.state(), {
    kind: "active",
    session: { identity: { id: "2", user: "bob", role: "viewer" }, csrf: "token-2" },
  })
})

test("the handler gets the generation of the session that sent the request", async () => {
  const seen: number[] = []
  setUnauthorizedHandler((generation) => {
    seen.push(generation)
  })
  session.set({ identity: ADMIN, csrf: "token-1" })
  const sent = session.generation()
  const { send } = stubFetch(() => new Response(null, { status: 401 }))
  await request("GET", "/api/stats", {}, send)
  assert.deepEqual(seen, [sent])
})

test("the request passes the abort signal of the caller to fetch", async () => {
  const controller = new AbortController()
  const { calls, send } = stubFetch(() => json({}))
  await request("GET", "/api/health", { signal: controller.signal }, send)
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("a cleared handler does not run", async () => {
  let runs = 0
  setUnauthorizedHandler(() => {
    runs += 1
  })
  setUnauthorizedHandler(null)
  const { send } = stubFetch(() => new Response(null, { status: 401 }))
  const result = await request("GET", "/api/stats", {}, send)
  assert.equal(runs, 0)
  assert.equal(result.ok, false)
})

test("a status other than 401 does not run the handler", async () => {
  let runs = 0
  setUnauthorizedHandler(() => {
    runs += 1
  })
  const { send } = stubFetch(() => new Response(null, { status: 403 }))
  await request("GET", "/api/accounts", {}, send)
  assert.equal(runs, 0)
})

test("a network failure answers a problem with its own type", async () => {
  const send = (async () => {
    throw new TypeError("Failed to fetch")
  }) as typeof fetch
  const result = await request("GET", "/api/health", {}, send)
  assert.equal(result.ok, false)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
  assert.equal(result.problem.status, 0)
  assert.equal(result.problem.detail, "Failed to fetch")
})

test("a thrown value that is not an Error gives its text as the detail", async () => {
  const send = (async () => {
    throw "offline"
  }) as typeof fetch
  const result = await request("GET", "/api/health", {}, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
  assert.equal(result.problem.detail, "offline")
})

test("a success with broken JSON answers a problem and does not throw", async () => {
  let runs = 0
  setUnauthorizedHandler(() => {
    runs += 1
  })
  const { send } = stubFetch(() => new Response("{ not json", { headers: { "content-type": "application/json" } }))
  const result = await request("GET", "/api/health", {}, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  assert.equal(result.problem.status, 0)
  assert.ok(result.problem.detail)
  assert.equal(runs, 0)
})

test("a success whose body stops in the middle answers a problem and does not throw", async () => {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"status":'))
      controller.error(new Error("connection reset"))
    },
  })
  const { send } = stubFetch(() => new Response(body, { headers: { "content-type": "application/json" } }))
  const result = await request("GET", "/api/health", {}, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  assert.equal(result.problem.detail, "connection reset")
})

// The scan finds a call by its name. It cannot find fetch that a variable
// holds under another name, so a review still checks for that.
const NETWORK_CALLS = /\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\b|\bEventSource\b|\bWebSocket\b/

// The one exception: the script of `pnpm api:fetch` reads the OpenAPI document of a server into
// the fixture. It runs in Node on the machine of a developer, and never in the console.
const FETCH_SCRIPT = join("scripts", "api-fetch.ts")

test("no file outside lib/api/ calls fetch or another network API", () => {
  const files = sourceFiles().filter((path) => {
    const name = relative(ROOT, path)
    return !name.startsWith(`lib${sep}api${sep}`) && name !== FETCH_SCRIPT
  })
  assert.ok(files.length > 0, "the scan found no source files")
  const callers = files.filter((path) => NETWORK_CALLS.test(readFileSync(path, "utf8")))
  assert.deepEqual(
    callers.map((path) => relative(ROOT, path)),
    [],
  )
})

function forgeryRefusal(): Response {
  return new Response(
    JSON.stringify({
      type: "/problems/forgery-token",
      title: "This request needs the session's forgery token",
      status: 403,
      detail: "the token does not match",
    }),
    { status: 403, headers: { "content-type": "application/problem+json" } },
  )
}

// A login in another tab replaced the cookie, so the forgery token of this
// tab belongs to an ended session. The server refuses it with a 403.
test("a 403 that refuses the forgery token ends the session like a 401", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const result = await request("POST", "/api/accounts", { body: {} }, (async () => forgeryRefusal()) as typeof fetch)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 403)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("a 403 that refuses the forgery token after a newer login keeps the newer session", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const held = heldFetch()
  const late = request("POST", "/api/accounts", { body: {} }, held.send)
  const bob = { identity: { id: "2", user: "bob", role: "viewer" as const }, csrf: "token-2" }
  session.set(bob)
  held.answer(forgeryRefusal())
  await late
  assert.deepEqual(session.state(), { kind: "active", session: bob })
})

test("the text option sends the string as it is, as plain text in UTF-8", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const text = '@ 300 IN TXT "café"\n'
  await request("PUT", "/api/zones/a/import", { text }, send)
  const headers = headersOf(calls[0])
  assert.equal(headers.get("content-type"), "text/plain; charset=utf-8")
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, text)
})

test("request has no call shape with both a body and a text", () => {
  const { send } = stubFetch(() => new Response(null, { status: 204 }))
  // The type refuses the two together. The call never runs.
  const call = () =>
    // @ts-expect-error: a request carries a JSON body or a text, never both.
    request("PUT", "/api/zones/a/import", { text: "a", body: {} }, send)
  assert.equal(typeof call, "function")
})
