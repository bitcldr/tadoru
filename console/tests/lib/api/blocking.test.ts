import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { readBlockingState, setBlockingState } from "../../../lib/api/blocking.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, heldFetch, json, stubFetch } from "../../helpers.ts"

const OPERATOR = { id: "1", user: "ada", role: "operator" as const }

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

test("readBlockingState sends GET /api/blocking/state and gives on", async () => {
  const { calls, send } = stubFetch(() => json({ state: "on" }))
  const result = await readBlockingState(undefined, send)
  assert.equal(calls[0]?.url, "/api/blocking/state")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: { state: "on" }, etag: undefined })
})

test("readBlockingState gives an off with remaining_seconds", async () => {
  const { send } = stubFetch(() => json({ state: "off", remaining_seconds: 272 }))
  const result = await readBlockingState(undefined, send)
  assert.deepEqual(result, { ok: true, data: { state: "off", remaining_seconds: 272 }, etag: undefined })
})

test("readBlockingState passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readBlockingState(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("setBlockingState of a timed off sends PUT { disabled: true, seconds } with the forgery token", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const answer = { state: "off", remaining_seconds: 300 }
  const { calls, send } = stubFetch(() => json(answer))
  const result = await setBlockingState({ kind: "off", seconds: 300 }, send)
  assert.equal(calls[0]?.url, "/api/blocking/state")
  assert.equal(calls[0]?.init.method, "PUT")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), { disabled: true, seconds: 300 })
  assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
})

test("setBlockingState of an off until turned on sends { disabled: true } and no seconds", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ state: "off" }))
  await setBlockingState({ kind: "off-until-on" }, send)
  assert.equal(calls[0]?.init.method, "PUT")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), { disabled: true })
})

test("setBlockingState of on sends { disabled: false } and never seconds", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ state: "on" }))
  const result = await setBlockingState({ kind: "on" }, send)
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  const body = bodyOf(calls[0])
  assert.deepEqual(body, { disabled: false })
  assert.equal(Object.hasOwn(body as object, "seconds"), false)
  assert.deepEqual(result, { ok: true, data: { state: "on" }, etag: undefined })
})

test("setBlockingState sends no Idempotency-Key, because a second PUT leaves what the first left", async () => {
  session.set({ identity: OPERATOR, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ state: "on" }))
  await setBlockingState({ kind: "on" }, send)
  assert.equal(new Headers(calls[0]?.init.headers).has("idempotency-key"), false)
})

for (const [status, type, title] of [
  [400, "/problems/bad-request", "The body is not JSON"],
  [403, "/problems/forbidden", "Your role cannot do this"],
  [415, "/problems/unsupported-media-type", "The body is not application/json"],
  [422, "/problems/invalid-body", "seconds is out of range"],
] as const) {
  test(`setBlockingState gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, type, title))
    const result = await setBlockingState({ kind: "off", seconds: 300 }, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, type)
    assert.equal(result.problem.title, title)
  })
}

test("readBlockingState gives the problem of a 403", async () => {
  const { send } = stubFetch(() => problem(403, "/problems/forbidden", "No credential"))
  const result = await readBlockingState(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 403)
})
