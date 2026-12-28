import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { endSession, endSessions, readSessions } from "../../../lib/api/sessions.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

afterEach(() => {
  setUnauthorizedHandler(null)
  session.clear()
})

const ROW = { id: "7a9282af6cc6", account: "3", created_at: 1, expires_at: 2, current: true }

test("readSessions sends GET /api/sessions for the own ones, and account=all for those of every account", async () => {
  const { calls, send } = stubFetch(() => json({ sessions: [ROW] }))
  const own = await readSessions("own", undefined, send)
  await readSessions("all", undefined, send)
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    ["GET /api/sessions", "GET /api/sessions?account=all"],
  )
  assert.deepEqual(own, { ok: true, data: [ROW], etag: undefined })
})

test("readSessions passes its signal to fetch, and gives the problem of the server", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readSessions("own", controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
  const refused = await readSessions(
    "all",
    undefined,
    stubFetch(() => problem(403, { type: "/problems/forbidden", title: "No" })).send,
  )
  assert.equal(!refused.ok && refused.problem.status, 403)
})

test("endSession and endSessions send their DELETE with the id encoded and the forgery token, and a 204 is a success", async () => {
  session.set({ identity: { id: "3", user: "eve", role: "viewer" }, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const answers = [
    await endSession("a/b", send),
    await endSessions("a/b", true, send),
    await endSessions("4", false, send),
  ]
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    [
      "DELETE /api/sessions/a%2Fb",
      "DELETE /api/accounts/a%2Fb/sessions?keep=current",
      "DELETE /api/accounts/4/sessions",
    ],
  )
  for (const call of calls) assert.equal(headersOf(call).get("x-csrf-token"), "token-1")
  for (const answer of answers) assert.equal(answer.ok, true)
})

test("a 404 of an end keeps the session of the page, and a 401 ends it", async () => {
  let ended = 0
  setUnauthorizedHandler(() => (ended += 1))
  const gone = await endSession("x", stubFetch(() => problem(404, { type: "/problems/not-found", title: "No" })).send)
  assert.equal(!gone.ok && gone.problem.status, 404)
  assert.equal(ended, 0)
  await endSession("x", stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "No" })).send)
  assert.equal(ended, 1)
})
