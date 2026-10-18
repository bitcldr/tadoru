import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { createToken, readTokens, revokeToken } from "../../../lib/api/tokens.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, heldFetch, json, stubFetch } from "../../helpers.ts"

const VIEWER = { id: "3", user: "eve", role: "viewer" as const }

afterEach(() => {
  session.clear()
})

function problem(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify({ status, ...body }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

function headersOf(call: Call | undefined): Headers {
  assert.ok(call, "fetch was not called")
  return new Headers(call.init.headers)
}

const ROW = { id: "7a9282af6cc6", label: "a dashboard", account: "3", created_at: 1_760_000_000 }
const CREATED = { id: "7a9282af6cc6", token: "tdr_7a9282af6cc6_secret" }

test("readTokens sends GET /api/tokens and gives the rows", async () => {
  const { calls, send } = stubFetch(() => json([ROW]))
  const result = await readTokens(undefined, send)
  assert.equal(calls[0]?.url, "/api/tokens")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: [ROW], etag: undefined })
})

test("readTokens passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readTokens(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("readTokens gives a network problem when fetch fails", async () => {
  const send = (async () => {
    throw new TypeError("Failed to fetch")
  }) as typeof fetch
  const result = await readTokens(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

test("createToken with a label sends POST /api/tokens with the forgery token and { label }, and a 201 is a success", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(CREATED, 201))
  const result = await createToken("a dashboard", send)
  assert.equal(calls[0]?.url, "/api/tokens")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { label: "a dashboard" })
  assert.deepEqual(result, { ok: true, data: CREATED, etag: undefined })
})

for (const label of [undefined, ""]) {
  test(`createToken with no label (${JSON.stringify(label)}) sends no body`, async () => {
    const { calls, send } = stubFetch(() => json(CREATED, 201))
    const result = await createToken(label, send)
    assert.equal(calls[0]?.init.body, undefined)
    assert.equal(headersOf(calls[0]).get("content-type"), null)
    assert.ok(result.ok)
  })
}

test("revokeToken sends DELETE to the path of the token, with the id encoded, and a 204 is a success", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const result = await revokeToken("7a/9 2", send)
  assert.equal(calls[0]?.url, "/api/tokens/7a%2F9%202")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
})

const CASES = [
  [
    "createToken",
    422,
    {
      type: "/problems/invalid-label",
      title: "That label is too long",
      detail: "a token's label is at most 200 characters",
    },
    (send: typeof fetch) => createToken("x".repeat(201), send),
  ],
  [
    "revokeToken",
    403,
    { type: "/problems/forbidden", title: "Forbidden" },
    (send: typeof fetch) => revokeToken("7a9282af6cc6", send),
  ],
  [
    "revokeToken",
    404,
    { type: "/problems/not-found", title: "Not found" },
    (send: typeof fetch) => revokeToken("7a9282af6cc6", send),
  ],
] as const

for (const [name, status, body, call] of CASES) {
  test(`${name} gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await call(send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, body.type)
    assert.equal(result.problem.title, body.title)
    if ("detail" in body) assert.equal(result.problem.detail, body.detail)
  })
}
