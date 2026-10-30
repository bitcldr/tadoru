// 07-server-state.md, "The client" (ADR-046). The interceptors and call of lib/api/client.ts, on
// the one client that the generator makes. This file loads the generated client, as the route
// functions of lib/api/ do, so it can send calls that no moved route sends yet.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join, relative, sep } from "node:path"
import { afterEach, test } from "node:test"

import { call, setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { client } from "../../../lib/api/gen/client.gen.ts"
import { logIn } from "../../../lib/api/gen/sdk.gen.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, ROOT, sourceFiles, stubFetch } from "../../helpers.ts"

const ADMIN = { id: "1", user: "ada", role: "admin" as const }
const BOB = { identity: { id: "2", user: "bob", role: "viewer" as const }, csrf: "token-2" }

afterEach(() => {
  session.clear()
  setUnauthorizedHandler(null)
})

// Counts the runs of the 401 handler, and keeps the generation of each.
function countRuns(): number[] {
  const seen: number[] = []
  setUnauthorizedHandler((generation) => {
    seen.push(generation)
  })
  return seen
}

function throwing(error: unknown): typeof fetch {
  return (async () => {
    throw error
  }) as typeof fetch
}

const FORGERY = { type: "/problems/forgery-token", title: "Forgery token", detail: "the token does not match" }

test("a read sends Accept: application/json and no forgery token", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ status: "ok" }))
  const result = await call(client.get({ url: "/api/health", fetch: send }))
  assert.deepEqual(result, { ok: true, data: { status: "ok" }, etag: undefined })
  assert.equal(calls[0]?.url, "/api/health")
  assert.equal(calls[0]?.init.method, "GET")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("accept"), "application/json")
  assert.equal(headers.has("x-csrf-token"), false)
})

test("a call goes to the origin of the page, which is console.invalid in Node", async () => {
  const urls: string[] = []
  const send = (async (request: Request) => {
    urls.push(request.url)
    return json({})
  }) as typeof fetch
  await call(client.get({ url: "/api/health", fetch: send }))
  assert.deepEqual(urls, ["http://console.invalid/api/health"])
})

test("an Accept of the call takes the place of application/json", async () => {
  const { calls, send } = stubFetch(() => new Response("a = 1", { headers: { "content-type": "text/plain" } }))
  const result = await call(client.get({ url: "/api/config", headers: { accept: "text/plain" }, fetch: send }))
  assert.deepEqual(result, { ok: true, data: "a = 1", etag: undefined })
  assert.equal(headersOf(calls[0]).get("accept"), "text/plain")
})

test("a change sends x-csrf-token from the store, and the body as JSON", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({}))
  await call(client.post({ url: "/api/cache/flush", body: { all: true }, fetch: send }))
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.equal(calls[0]?.init.body, JSON.stringify({ all: true }))
})

test("a HEAD sends no forgery token", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 200 }))
  await call(client.head({ url: "/api/health", fetch: send }))
  assert.equal(headersOf(calls[0]).has("x-csrf-token"), false)
})

// A call can name another base URL. The forgery token goes only to the origin of the console.
test("a change to another origin sends no forgery token, and one to the own origin does", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const seen: [string, string | null][] = []
  const send = (async (request: Request) => {
    seen.push([new URL(request.url).origin, request.headers.get("x-csrf-token")])
    return json({})
  }) as typeof fetch
  await call(client.post({ baseUrl: "https://other.example", url: "/api/cache/flush", body: {}, fetch: send }))
  await call(client.post({ url: "/api/cache/flush", body: {}, fetch: send }))
  assert.deepEqual(seen, [
    ["https://other.example", null],
    ["http://console.invalid", "token-1"],
  ])
})

test("a change without a token in the store sends no x-csrf-token", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await call(client.post({ url: "/api/session", body: { user: "ada", password: "x" }, fetch: send }))
  assert.equal(headersOf(calls[0]).has("x-csrf-token"), false)
})

test("a change sends If-Match and Idempotency-Key if the route gives them", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({}))
  const headers = { "if-match": '"rev-7"', "idempotency-key": "key-1" }
  await call(client.patch({ url: "/api/config", body: {}, headers, fetch: send }))
  assert.equal(headersOf(calls[0]).get("if-match"), '"rev-7"')
  assert.equal(headersOf(calls[0]).get("idempotency-key"), "key-1")
})

test("a change without them sends no If-Match, no Idempotency-Key and no Content-Type", async () => {
  const { calls, send } = stubFetch(() => json({}))
  await call(client.delete({ url: "/api/session", fetch: send }))
  const headers = headersOf(calls[0])
  assert.equal(headers.has("if-match"), false)
  assert.equal(headers.has("idempotency-key"), false)
  assert.equal(headers.has("content-type"), false)
})

test("a text body goes as it is, as plain text in UTF-8", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const text = '@ 300 IN TXT "café"\n'
  const headers = { "content-type": "text/plain; charset=utf-8" }
  await call(client.put({ url: "/api/zones/a/import", body: text, bodySerializer: null, headers, fetch: send }))
  assert.equal(headersOf(calls[0]).get("content-type"), "text/plain; charset=utf-8")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, text)
})

// The client gives {} for an answer with no body. The console gave undefined before.
test("a 204, and a success of length 0, give undefined", async () => {
  for (const answer of [
    () => new Response(null, { status: 204 }),
    () => new Response(null, { status: 200, headers: { "content-type": "application/json", "content-length": "0" } }),
  ]) {
    const result = await call(client.delete({ url: "/api/session", fetch: stubFetch(answer).send }))
    assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
  }
})

test("the ETag of an answer comes back as etag, and an empty ETag as no etag", async () => {
  for (const [etag, expected] of [
    ['"rev-8"', '"rev-8"'],
    ["", undefined],
  ] as const) {
    const { send } = stubFetch(() => json({ a: 1 }, 200, { etag }))
    const result = await call(client.get({ url: "/api/config", fetch: send }))
    assert.deepEqual(result, { ok: true, data: { a: 1 }, etag: expected })
  }
})

test("a failure answers the problem document of the server", async () => {
  const { send } = stubFetch(() => problem(403, { type: "auth/forbidden", title: "Forbidden" }))
  const result = await call(client.get({ url: "/api/accounts", fetch: send }))
  assert.deepEqual(result, { ok: false, problem: { type: "auth/forbidden", title: "Forbidden", status: 403 } })
})

test("a body that is not a problem document gives about:blank with the status", async () => {
  for (const answer of [
    () => new Response("upstream down", { status: 502, statusText: "Bad Gateway" }),
    () => json({ type: "x" }, 502),
  ]) {
    const result = await call(client.get({ url: "/api/stats", fetch: stubFetch(answer).send }))
    assert.equal(result.ok, false)
    if (!result.ok) assert.deepEqual(result.problem.type, "about:blank")
    if (!result.ok) assert.deepEqual(result.problem.status, 502)
  }
})

test("a 401 runs the handler once, with the generation of the request, and answers the problem", async () => {
  const seen = countRuns()
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => new Response(null, { status: 401, statusText: "Unauthorized" }))
  const result = await call(client.get({ url: "/api/stats", fetch: send }))
  assert.deepEqual(seen, [session.generation()])
  assert.deepEqual(result, { ok: false, problem: { type: "about:blank", title: "Unauthorized", status: 401 } })
})

test("ignoreUnauthorized in the meta of a call of the SDK skips the handler", async () => {
  const seen = countRuns()
  const { send } = stubFetch(() => new Response(null, { status: 401 }))
  const login = { user: "ada", password: "a long enough passphrase" }
  const result = await call(logIn({ body: login, meta: { ignoreUnauthorized: true }, fetch: send }))
  assert.deepEqual(seen, [])
  assert.equal(result.ok, false)
})

test("a forgery 403 with ignoreUnauthorized in meta runs no handler", async () => {
  const seen = countRuns()
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(403, FORGERY))
  const login = { user: "ada", password: "a long enough passphrase" }
  await call(logIn({ body: login, meta: { ignoreUnauthorized: true }, fetch: send }))
  assert.deepEqual(seen, [])
})

// The generation belongs to the options of the call, so another interceptor that gives a new
// Request does not make a late 401 end the newer session.
test("a 401 of an old generation keeps the newer session after an interceptor gives a new Request", async () => {
  const id = client.interceptors.request.use((request) => new Request(request))
  try {
    setUnauthorizedHandler(session.clear)
    session.set({ identity: ADMIN, csrf: "token-1" })
    const held = heldFetch()
    const late = call(client.get({ url: "/api/stats", fetch: held.send }))
    await held.nextCall()
    session.set(BOB)
    held.answer(new Response(null, { status: 401 }))
    await late
    assert.deepEqual(session.state(), { kind: "active", session: BOB })
  } finally {
    client.interceptors.request.eject(id)
  }
})

test("a cleared handler, and a status other than 401, do not run the handler", async () => {
  const seen = countRuns()
  await call(client.get({ url: "/api/accounts", fetch: stubFetch(() => new Response(null, { status: 403 })).send }))
  setUnauthorizedHandler(null)
  await call(client.get({ url: "/api/stats", fetch: stubFetch(() => new Response(null, { status: 401 })).send }))
  assert.deepEqual(seen, [])
})

// A request that went out under an older session can answer 401 after a newer login. That 401
// is about the old session, so the new one stays.
test("a 401 of an old generation does not end the newer session", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const held = heldFetch()
  const late = call(client.get({ url: "/api/stats", fetch: held.send }))
  await held.nextCall()
  session.set(BOB)
  held.answer(new Response(null, { status: 401 }))
  await late
  assert.deepEqual(session.state(), { kind: "active", session: BOB })
})

// A login in another tab replaced the cookie, so the forgery token of this tab belongs to an
// ended session. The server refuses it with a 403.
test("a 403 that refuses the forgery token ends the session like a 401", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(403, FORGERY))
  const result = await call(client.post({ url: "/api/accounts", body: {}, fetch: send }))
  assert.ok(!result.ok)
  assert.equal(result.problem.type, FORGERY.type)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("a 403 that refuses the forgery token after a newer login keeps the newer session", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const held = heldFetch()
  const late = call(client.post({ url: "/api/accounts", body: {}, fetch: held.send }))
  await held.nextCall()
  session.set(BOB)
  held.answer(problem(403, FORGERY))
  await late
  assert.deepEqual(session.state(), { kind: "active", session: BOB })
})

test("the call passes the abort signal of the caller to fetch", async () => {
  const controller = new AbortController()
  const { nextCall, send } = heldFetch()
  void call(client.get({ url: "/api/health", signal: controller.signal, fetch: send }))
  assert.ok(followsSignal(await nextCall(), controller))
})

test("no answer gives the network problem, with the text of what was thrown", async () => {
  for (const [error, detail] of [
    [new TypeError("Failed to fetch"), "Failed to fetch"],
    ["offline", "offline"],
  ] as const) {
    const result = await call(client.get({ url: "/api/health", fetch: throwing(error) }))
    assert.deepEqual(result, {
      ok: false,
      problem: { type: NETWORK_PROBLEM_TYPE, title: "Network failure", status: 0, detail },
    })
  }
})

test("a call that throws gives a Result, and never throws", async () => {
  const result = await call(Promise.reject(new Error("an interceptor broke")))
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

test("broken JSON on a 200 gives the bad-body problem, and runs no handler", async () => {
  const seen = countRuns()
  const { send } = stubFetch(() => new Response("{ not json", { headers: { "content-type": "application/json" } }))
  const result = await call(client.get({ url: "/api/health", fetch: send }))
  assert.ok(!result.ok)
  assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  assert.equal(result.problem.status, 0)
  assert.ok(result.problem.detail)
  assert.deepEqual(seen, [])
})

// An answer whose body starts, then fails as the stop says.
function cutBody(
  stop: (body: ReadableStreamDefaultController<Uint8Array>, request: Request) => void,
  init: ResponseInit = { headers: { "content-type": "application/json" } },
): typeof fetch {
  return (async (request: Request) => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"live":'))
        stop(controller, request)
      },
    })
    return new Response(body, init)
  }) as typeof fetch
}

test("a break in the middle of the body gives the network problem", async () => {
  const send = cutBody((body) => body.error(new Error("connection reset")))
  const result = await call(client.get({ url: "/api/health", fetch: send }))
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
  assert.equal(result.problem.detail, "connection reset")
})

// ADR-023.4: an abort gives the network problem, also after the answer started.
test("an abort in the middle of the body gives the network problem", async () => {
  const controller = new AbortController()
  const send = cutBody((body, request) => {
    request.signal.addEventListener("abort", () => body.error(request.signal.reason))
    queueMicrotask(() => controller.abort())
  })
  const result = await call(client.get({ url: "/api/health", signal: controller.signal, fetch: send }))
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

// ADR-023.4: a 503 cut by the deadline while the server still writes stays unknown, so the save
// sends it again. So a cut in the body of a failure is a network problem too.
test("a break or an abort in the middle of the body of a failure gives the network problem", async () => {
  const failure = (status: number) => ({ status, headers: { "content-type": "application/problem+json" } })
  const cut = cutBody((body) => body.error(new Error("connection reset")), failure(503))
  const broken = await call(client.get({ url: "/api/health", fetch: cut }))
  assert.ok(!broken.ok)
  assert.equal(broken.problem.type, NETWORK_PROBLEM_TYPE)
  const controller = new AbortController()
  const stopped = cutBody((body, request) => {
    request.signal.addEventListener("abort", () => body.error(request.signal.reason))
    queueMicrotask(() => controller.abort())
  }, failure(409))
  const aborted = await call(client.patch({ url: "/api/config", body: {}, signal: controller.signal, fetch: stopped }))
  assert.ok(!aborted.ok)
  assert.equal(aborted.problem.type, NETWORK_PROBLEM_TYPE)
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
