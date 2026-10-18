import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { request, setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { UNKNOWN_ROLE_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { logIn, logOut, setUp } from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, json, stubFetch } from "../../helpers.ts"

function problem(status: number, title: string, detail: string) {
  return new Response(JSON.stringify({ type: `/problems/${status}`, title, status, detail }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

function bodyOf(call: Call | undefined): unknown {
  assert.ok(call, "fetch was not called")
  return JSON.parse(String(call.init.body))
}

const ADMIN = { id: "b470dfe3a6d01b92", user: "alice", role: "admin" as const }

afterEach(() => {
  session.clear()
  setUnauthorizedHandler(null)
})

test("logIn sends POST /api/session with the user and the password", async () => {
  const { calls, send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1" }))
  await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(calls[0]?.url, "/api/session")
  assert.equal(calls[0]?.init.method, "POST")
  assert.deepEqual(bodyOf(calls[0]), { user: "alice", password: "a long enough passphrase" })
})

test("logIn fills the store with the identity and the token of the answer", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1" }))
  const result = await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.deepEqual(result, { ok: true, data: ADMIN, etag: undefined })
  assert.deepEqual(session.state(), { kind: "active", session: { identity: ADMIN, csrf: "token-1" } })
})

test("logIn answers the problem of the server and leaves the store empty", async () => {
  const { send } = stubFetch(() => problem(401, "Not a login", "those are not credentials this server knows"))
  const result = await logIn({ user: "alice", password: "wrong password!" }, send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 401)
    assert.equal(result.problem.title, "Not a login")
  }
  assert.equal(session.get(), null)
})

test("logIn refuses a role that the console does not know", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, role: "owner", csrf: "token-1" }))
  const result = await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.type, UNKNOWN_ROLE_PROBLEM_TYPE)
    assert.equal(result.problem.status, 0)
    assert.match(result.problem.detail ?? "", /owner/)
  }
  assert.equal(session.get(), null)
})

test("logIn keeps a session without a token when the answer has csrf null or none", async () => {
  for (const answer of [{ ...ADMIN, csrf: null }, ADMIN]) {
    const { send } = stubFetch(() => json(answer))
    const result = await logIn({ user: "alice", password: "a long enough passphrase" }, send)
    assert.equal(result.ok, true)
    assert.deepEqual(session.get(), { identity: ADMIN, csrf: undefined })
    session.clear()
  }
})

test("setUp sends POST /api/setup with the token, the user and the password", async () => {
  const { calls, send } = stubFetch(() => json(ADMIN))
  await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(calls[0]?.url, "/api/setup")
  assert.equal(calls[0]?.init.method, "POST")
  assert.deepEqual(bodyOf(calls[0]), { token: "aa11.bb22", user: "alice", password: "a long enough passphrase" })
})

// The server answers setup with the identity only: no cookie and no forgery
// token. So the store stays empty, and the setup page opens the login page.
test("setUp answers the identity and leaves the store empty", async () => {
  const { send } = stubFetch(() => json(ADMIN))
  const result = await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.deepEqual(result, { ok: true, data: ADMIN, etag: undefined })
  assert.equal(session.get(), null)
})

test("setUp answers the problem of the server", async () => {
  const { send } = stubFetch(() => problem(409, "That name is taken", "an account with that name already exists"))
  const result = await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 409)
    assert.equal(result.problem.detail, "an account with that name already exists")
  }
})

test("setUp refuses a role that the console does not know", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, role: "owner" }))
  const result = await setUp({ token: "aa11.bb22", user: "alice", password: "a long enough passphrase" }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, UNKNOWN_ROLE_PROBLEM_TYPE)
  assert.equal(session.get(), null)
})

test("logOut sends DELETE /api/session with the token, and clears the store", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const result = await logOut(send)
  assert.equal(result.ok, true)
  assert.equal(calls[0]?.url, "/api/session")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.equal(session.get(), null)
})

test("logOut answers the problem of the server on a refusal, and keeps the store", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(403, "Forgery token", "the session's forgery token is missing or wrong"))
  const result = await logOut(send)
  assert.equal(result.ok, false)
  if (!result.ok) {
    assert.equal(result.problem.status, 403)
    assert.equal(result.problem.title, "Forgery token")
  }
  assert.deepEqual(session.state(), { kind: "active", session: { identity: ADMIN, csrf: "token-1" } })
})

test("logOut marks the logout while the request runs, and ends with the reason logout", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  let during: session.SessionState | undefined
  const send = (async () => {
    during = session.state()
    return new Response(null, { status: 204 })
  }) as typeof fetch
  await logOut(send)
  assert.equal(during?.kind, "leaving")
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

// The session ended on the server before: the user is logged out all the
// same, so the console shows no failure.
test("logOut takes a 401 as done, and clears the store", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(401, "Not logged in", "no session"))
  const result = await logOut(send)
  assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

// The session context registers store.clear as the 401 handler. The handler
// runs before logOut sees the answer, and the reason must still be logout,
// so the login page opens with no next.
test("a 401 to the logout through the handler of the session context ends with the reason logout", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(401, "Not logged in", "no session"))
  await logOut(send)
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

// Any other 401 means that the session expired, so the login page keeps the
// current page in next.
test("a 401 to another request through the handler ends with the reason expired", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { send } = stubFetch(() => problem(401, "Not logged in", "no session"))
  await request("GET", "/api/health", {}, send)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})
