// DELETE /api/accounts/{account}/totp: the request, and which refusals keep the session.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { takeFactor } from "../../../lib/api/second-factor.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, problem, stubFetch } from "../../helpers.ts"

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
