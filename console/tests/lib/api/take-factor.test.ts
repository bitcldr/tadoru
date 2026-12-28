// DELETE /api/accounts/{account}/totp: the request, and which refusals keep the session.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { takeFactor } from "../../../lib/api/second-factor.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, problem, stalledFetch, stubFetch } from "../../helpers.ts"

const PROOF = { password: "the password of ada", code: "123456" }

afterEach(() => {
  setUnauthorizedHandler(null)
  session.clear()
})
const logIn = () => session.set({ identity: { id: "1", user: "ada", role: "admin" }, csrf: "token-1" })

test("takeFactor sends the proof of the user in the body, and nothing of it in the address", async () => {
  logIn()
  const { calls, send } = stubFetch(() => json({ sessions_ended: 2 }))
  const result = await takeFactor("a/2", { proof: PROOF }, send)
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(calls[0]?.url, "/api/accounts/a%2F2/totp")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { proof: PROOF })
  assert.deepEqual(result, { ok: true, data: { sessions_ended: 2 }, etag: undefined })
})

test("a form with no password sends an empty one, so the server refuses it", async () => {
  logIn()
  const { calls, send } = stubFetch(() => json({ sessions_ended: 0 }))
  await takeFactor("2", {}, send)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { proof: { password: "" } })
})

for (const [name, setting, ends] of [
  ["a 401 that names the proof keeps the session", "proof", false],
  ["a 401 that names nothing ends the session", undefined, true],
] as const) {
  test(name, async () => {
    logIn()
    let ended = false
    setUnauthorizedHandler(() => (ended = true))
    const { send } = stubFetch(() => problem(401, { type: "/problems/code-wrong", title: "No", setting }))
    assert.equal((await takeFactor("2", { proof: PROOF }, send)).ok, false)
    assert.equal(ended, ends)
  })
}

test("a request with no answer ends after its deadline", async () => {
  logIn()
  const answer = await takeFactor("2", { proof: PROOF }, stalledFetch().send, 20)
  assert.equal(!answer.ok && answer.problem.type, "console/network")
})

test("a good answer with a missing part is a lost answer, and its problem holds no part of the body", async () => {
  const empty = () => new Response(null, { status: 200, headers: { "content-length": "0" } })
  const cut = () => new Response('{"sessions_ended":7', { headers: { "content-type": "application/json" } })
  for (const give of [() => json({}), () => json(null), () => json({ sessions_ended: "7" }), empty, cut]) {
    logIn()
    const answer = await takeFactor("2", { proof: PROOF }, stubFetch(give).send)
    assert.equal(!answer.ok && answer.problem.type, "console/bad-body")
    assert.equal(JSON.stringify(answer).includes("7"), false)
  }
})
