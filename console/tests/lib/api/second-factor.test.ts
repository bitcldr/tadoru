import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { readHealth } from "../../../lib/api/health.ts"
import { beginFactor, turnFactorOn } from "../../../lib/api/second-factor.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const CODES = Array.from({ length: 10 }, (_, n) => `k7qd-2m7x-aaaa-bbb${n}`)
const ON = { csrf: "token-2", recovery_codes: CODES, sessions_ended: 1 }
const FIRST = { enrollment: "e1", code: "123456" }

function start(): number {
  session.set({
    identity: { id: "1", user: "ada", role: "admin" },
    csrf: "token-1",
    expiresAt: 99,
    wrongCodesBefore: 4,
  })
  setUnauthorizedHandler(session.clear)
  return session.generation()
}
afterEach(() => {
  setUnauthorizedHandler(null)
  session.clear()
})

test("a new secret takes the proof, and an empty password goes to the server, which refuses it", async () => {
  start()
  const { calls, send } = stubFetch(() => json({ enrollment: "e1", expires_at: 1, link: "l", secret: "s" }))
  await beginFactor("1", { proof: { password: "a password" } }, send)
  await beginFactor("1", {}, send)
  assert.deepEqual(
    calls.map((call) => [
      call.init.method,
      call.url,
      headersOf(call).get("x-csrf-token"),
      JSON.parse(String(call.init.body)),
    ]),
    [
      ["POST", "/api/accounts/1/totp", "token-1", { proof: { password: "a password" } }],
      ["POST", "/api/accounts/1/totp", "token-1", { proof: { password: "" } }],
    ],
  )
})

test("a wrong password and a wrong first code keep the session, and any other 401 ends it", async () => {
  start()
  const refuse = (setting?: string) => stubFetch(() => problem(401, { type: "/problems/x", title: "No", setting })).send
  await beginFactor("1", {}, refuse("proof"))
  await turnFactorOn("1", FIRST, refuse("code"))
  assert.equal(session.state().kind, "active")
  await turnFactorOn("1", FIRST, refuse())
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("the first code renews the forgery token and says that the factor is on, and the rest of the session stays", async () => {
  const before = start()
  const { calls, send } = stubFetch(() => json(ON))
  const answer = await turnFactorOn("1", FIRST, send)
  assert.equal(answer.ok, true)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), FIRST)
  const held = session.get()
  assert.deepEqual(
    [held?.csrf, held?.recoveryCodesLeft, typeof held?.secondFactorSince, held?.expiresAt, held?.wrongCodesBefore],
    ["token-2", 10, "number", 99, 4],
  )
  assert.notEqual(session.generation(), before)
  assert.equal(JSON.stringify(held).includes(CODES[0] ?? ""), false)
  // The next change carries the new token.
  await beginFactor("1", {}, send)
  assert.equal(headersOf(calls[1]).get("x-csrf-token"), "token-2")
})

const LATE = [
  ["a read with the old cookie", 401, "/problems/unauthenticated"],
  ["a change with the old forgery token", 403, "/problems/forgery-token"],
] as const
for (const [what, status, type] of LATE) {
  test(`${what} that is refused before or after the answer does not end the renewed session`, async () => {
    start()
    const turning = heldFetch()
    const later = heldFetch()
    const on = turnFactorOn("1", FIRST, turning.send)
    const slow = readHealth(undefined, later.send)
    await turning.nextCall()
    await readHealth(undefined, stubFetch(() => problem(status, { type, title: "No" })).send)
    assert.equal(session.state().kind, "active", "before the answer")
    turning.answer(json(ON))
    await on
    later.answer(problem(status, { type, title: "No" }))
    await slow
    assert.equal(session.get()?.csrf, "token-2")
  })
}

test("a refusal of the session during the first code ends it once the code did not renew it", async () => {
  start()
  const turning = heldFetch()
  const on = turnFactorOn("1", FIRST, turning.send)
  await turning.nextCall()
  await readHealth(undefined, stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "No" })).send)
  assert.equal(session.state().kind, "active")
  turning.answer(problem(500, { type: "about:blank", title: "No" }))
  await on
  await new Promise(setImmediate)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("an answer to the first code of an older session does not touch a newer one", async () => {
  start()
  const turning = heldFetch()
  const on = turnFactorOn("1", FIRST, turning.send)
  await turning.nextCall()
  session.set({ identity: { id: "2", user: "bob", role: "viewer" }, csrf: "bob" })
  turning.answer(json(ON))
  await on
  assert.deepEqual(session.get(), { identity: { id: "2", user: "bob", role: "viewer" }, csrf: "bob" })
})
