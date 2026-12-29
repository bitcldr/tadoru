import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver } from "@tanstack/query-core"

import { setForbiddenHandler, setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { readHealth } from "../../../lib/api/health.ts"
import { keys } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import {
  BAD_BODY_PROBLEM_TYPE,
  NETWORK_PROBLEM_TYPE,
  SUPERSEDED_PROBLEM_TYPE,
  UNKNOWN_ROLE_PROBLEM_TYPE,
} from "../../../lib/api/problem.ts"
import {
  logIn,
  logInChange,
  logOut,
  logOutChange,
  readOwnRights,
  readRightsAgain,
  readSession,
  setUp,
  setUpChange,
  LOGIN_DEADLINE_MS,
  stopSessionCalls,
} from "../../../lib/api/session.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, collectGarbage, heldFetch, json, stalledFetch, stubFetch } from "../../helpers.ts"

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
const BOB = { id: "c581e0f4b7e12c03", user: "bob", role: "viewer" as const }

// The cache of the read of the session.
const cache = makeQueryClient()

afterEach(() => {
  cache.clear()
  session.clear()
  setUnauthorizedHandler(null)
})

test("readSession sends GET /api/session and fills the store with the session of the cookie", async () => {
  const { calls, send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1", expires_at: 1789166216 }))
  await readSession(cache, send)
  assert.equal(calls[0]?.url, "/api/session")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(session.state(), {
    kind: "active",
    session: { identity: ADMIN, csrf: "token-1", expiresAt: 1789166216 },
  })
})

test("readSession leaves the store empty on a 401, and does not call the 401 handler", async () => {
  let handled = false
  setUnauthorizedHandler(() => {
    handled = true
  })
  const { send } = stubFetch(() => problem(401, "No session", "no cookie"))
  await readSession(cache, send)
  assert.equal(handled, false)
  assert.equal(session.get(), null)
})

test("readSession ends the read on a server without the route, and on an answer without an identity", async () => {
  for (const answer of [() => problem(405, "Method not allowed", "GET"), () => json({ user: "alice" })]) {
    const { send } = stubFetch(answer)
    await readSession(cache, send)
    assert.equal(session.get(), null)
  }
})

test("readSession sends nothing while the store holds a session", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "token-2" }))
  await readSession(cache, send)
  assert.equal(calls.length, 0)
  assert.equal(session.get()?.identity.user, "alice")
})

test("readSession sends one request for two calls while it runs", async () => {
  const held = heldFetch()
  const first = readSession(cache, held.send)
  const second = readSession(cache, held.send)
  held.answer(json({ ...ADMIN, csrf: "token-1" }))
  await Promise.all([first, second])
  assert.equal(held.calls.length, 1)
  assert.equal(session.get()?.identity.user, "alice")
})

test("a read that answers after a login starts changes nothing", async () => {
  const held = heldFetch()
  const read = readSession(cache, held.send)
  const login = stubFetch(() => json({ ...BOB, csrf: "token-2" }))
  await logIn({ user: "bob", password: "a long enough passphrase" }, login.send)
  held.answer(json({ ...ADMIN, csrf: "token-1" }))
  await read
  assert.deepEqual(session.state(), { kind: "active", session: { identity: BOB, csrf: "token-2" } })
})

test("readSession gives the state unreachable on a network failure and on a server error", async () => {
  const failures = [
    () => {
      throw new TypeError("Failed to fetch")
    },
    () => problem(503, "Unavailable", "the store is busy"),
  ]
  for (const answer of failures) {
    const { send } = stubFetch(answer)
    await readSession(cache, send)
    const state = session.state()
    assert.equal(state.kind, "unreachable")
    if (state.kind === "unreachable") assert.ok(state.problem.title)
  }
})

// A busy machine can collect garbage while the read waits for its deadline. The stub holds the
// Request as fetch does, so the deadline still stops the read.
test("readSession stops at its deadline and gives the state unreachable, also after a collection of garbage", async () => {
  const { send } = stalledFetch()
  setTimeout(collectGarbage, 5)
  await readSession(cache, send, 20)
  assert.equal(session.state().kind, "unreachable")
})

test("a cancel of the query of the session leaves the store as it was", async () => {
  const { send, nextCall } = stalledFetch()
  const read = readSession(cache, send)
  await nextCall()
  const before = session.state()
  await cache.cancelQueries({ queryKey: keys.session })
  await read
  await new Promise((resolve) => setTimeout(resolve, 10))
  assert.equal(session.state(), before)
})

test("a read of the session after a cancelled one runs, and fills the store", async () => {
  const { send, nextCall } = stalledFetch()
  const cancelled = readSession(cache, send)
  await nextCall()
  await cache.cancelQueries({ queryKey: keys.session })
  await cancelled

  const { calls, send: answers } = stubFetch(() => json({ ...ADMIN, csrf: "token-1" }))
  await readSession(cache, answers)

  assert.equal(calls.length, 1)
  assert.equal(cache.getQueryState(keys.session)?.status, "success")
  assert.equal(session.get()?.identity.user, "alice")
})

test("readSession from the state unreachable reads again and fills the store", async () => {
  await readSession(cache, stubFetch(() => problem(502, "Bad gateway", "no answer")).send)
  assert.equal(session.state().kind, "unreachable")
  const held = heldFetch()
  const read = readSession(cache, held.send)
  assert.equal(session.state().kind, "reading")
  held.answer(json({ ...ADMIN, csrf: "token-1" }))
  await read
  assert.equal(session.get()?.identity.user, "alice")
})

test("a read that answers after a login that failed changes nothing", async () => {
  const held = heldFetch()
  const read = readSession(cache, held.send)
  const login = stubFetch(() => problem(401, "Not a login", "those are not credentials this server knows"))
  await logIn({ user: "alice", password: "wrong password!" }, login.send)
  held.answer(json({ ...ADMIN, csrf: "token-1" }))
  await read
  assert.deepEqual(session.state(), { kind: "none", reason: "start" })
})

test("logIn keeps the end of the session that the answer gives", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1", expires_at: 1789166216 }))
  await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.equal(session.get()?.expiresAt, 1789166216)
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
  await readHealth(undefined, send)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

// The user sends a login, goes to setup and back, and logs in again. The
// first answer comes last. It must not clear or replace the newer session.
test("a failed login that answers after a newer login keeps the newer session", async () => {
  setUnauthorizedHandler(session.clear)
  const first = heldFetch()
  const older = logIn({ user: "alice", password: "wrong password!" }, first.send)
  const newer = await logIn({ user: "bob", password: "a long enough passphrase" }, (async () =>
    json({ ...BOB, csrf: "token-2" })) as typeof fetch)
  assert.equal(newer.ok, true)
  first.answer(problem(401, "Not a login", "those are not credentials this server knows"))
  const result = await older
  assert.ok(!result.ok)
  assert.equal(result.problem.type, SUPERSEDED_PROBLEM_TYPE)
  assert.deepEqual(session.state(), { kind: "active", session: { identity: BOB, csrf: "token-2" } })
})

test("a successful login that answers after a newer login does not replace the newer session", async () => {
  const first = heldFetch()
  const older = logIn({ user: "alice", password: "a long enough passphrase" }, first.send)
  await logIn({ user: "bob", password: "a long enough passphrase" }, (async () =>
    json({ ...BOB, csrf: "token-2" })) as typeof fetch)
  first.answer(json({ ...ADMIN, csrf: "token-1" }))
  const result = await older
  assert.ok(!result.ok)
  assert.equal(result.problem.type, SUPERSEDED_PROBLEM_TYPE)
  assert.deepEqual(session.state(), { kind: "active", session: { identity: BOB, csrf: "token-2" } })
})

test("a login that answers after a newer setup is superseded", async () => {
  const first = heldFetch()
  const older = logIn({ user: "alice", password: "a long enough passphrase" }, first.send)
  await setUp({ token: "aa11.bb22", user: "bob", password: "a long enough passphrase" }, (async () =>
    json(BOB)) as typeof fetch)
  first.answer(json({ ...ADMIN, csrf: "token-1" }))
  const result = await older
  assert.ok(!result.ok)
  assert.equal(result.problem.type, SUPERSEDED_PROBLEM_TYPE)
  assert.equal(session.get(), null)
})

// A 401 to the login or to setup means wrong words, not an ended session.
test("a 401 to the login does not call the 401 handler", async () => {
  let called = false
  setUnauthorizedHandler(() => {
    called = true
  })
  await logIn({ user: "alice", password: "wrong password!" }, (async () =>
    problem(401, "Not a login", "no")) as typeof fetch)
  await setUp({ token: "bad", user: "alice", password: "a long enough passphrase" }, (async () =>
    problem(401, "Bad token", "no")) as typeof fetch)
  assert.equal(called, false)
})

test("a success without an identity is a problem, and the store stays empty", async () => {
  const bodies: (() => Response)[] = [
    () => json(null),
    () => new Response(null, { status: 200 }),
    () => new Response("", { status: 200, headers: { "content-type": "application/json" } }),
    () => json({ id: "x", role: "admin" }),
    () => json({ id: "x", user: 7, role: "admin" }),
    () => json({ user: "alice", role: "admin" }),
    () => json({ id: "x", user: "alice" }),
    () => json("alice"),
  ]
  for (const body of bodies) {
    for (const call of [
      () => logIn({ user: "alice", password: "a long enough passphrase" }, (async () => body()) as typeof fetch),
      () =>
        setUp({ token: "t", user: "alice", password: "a long enough passphrase" }, (async () =>
          body()) as typeof fetch),
    ]) {
      const result = await call()
      assert.ok(!result.ok)
      assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
      assert.equal(result.problem.status, 0)
      assert.equal(session.get(), null)
    }
  }
})

// The browser applies the cookie of any answer that it gets. So a newer login
// or setup stops the older request before its answer comes.
test("a newer login or setup stops the request of the older one", async () => {
  const first = heldFetch()
  const older = logIn({ user: "alice", password: "a long enough passphrase" }, first.send)
  const second = heldFetch()
  const middle = setUp({ token: "aa11.bb22", user: "bob", password: "a long enough passphrase" }, second.send)
  assert.equal((await first.nextCall()).init.signal?.aborted, true)
  assert.equal((await second.nextCall()).init.signal?.aborted, false)
  await logIn({ user: "bob", password: "a long enough passphrase" }, (async () =>
    json({ ...BOB, csrf: "token-2" })) as typeof fetch)
  assert.equal(second.calls[0]?.init.signal?.aborted, true)
  first.answer(json({ ...ADMIN, csrf: "token-1" }))
  second.answer(json(BOB))
  for (const result of await Promise.all([older, middle])) {
    assert.ok(!result.ok)
    assert.equal(result.problem.type, SUPERSEDED_PROBLEM_TYPE)
  }
  assert.deepEqual(session.state(), { kind: "active", session: { identity: BOB, csrf: "token-2" } })
})

test("a login past its deadline did not reach the server, and the deadline is over the 35 seconds of the server", async () => {
  assert.equal(LOGIN_DEADLINE_MS > 35_000 && LOGIN_DEADLINE_MS <= 45_000, true)
  const { send } = stalledFetch()
  const result = await logIn({ user: "alice", password: "a long enough passphrase", code: "123456" }, send, 20)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
  assert.equal(session.get(), null)
})

test("stopSessionCalls stops the running login, and its answer changes nothing", async () => {
  const first = heldFetch()
  const older = logIn({ user: "alice", password: "a long enough passphrase" }, first.send)
  stopSessionCalls()
  assert.equal((await first.nextCall()).init.signal?.aborted, true)
  first.answer(json({ ...ADMIN, csrf: "token-1" }))
  const result = await older
  assert.ok(!result.ok)
  assert.equal(result.problem.type, SUPERSEDED_PROBLEM_TYPE)
  assert.equal(session.get(), null)
})

test("a second logOut while one runs sends no request and gives the same answer", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const held = heldFetch()
  const first = logOut(held.send)
  const second = logOut(held.send)
  assert.equal(first, second)
  held.answer(new Response(null, { status: 204 }))
  assert.equal((await first).ok, true)
  assert.equal(held.calls.length, 1)
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
  // After the answer, a new logout sends a new request.
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  await logOut(send)
  assert.equal(calls.length, 1)
})

// Another request got a 401 while the logout ran. The login page opened, and
// the user logged in again. The late answer to the logout must not end the
// new session, and the new login stops the logout request.
test("a logout that answers after a newer login keeps the newer session", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const held = heldFetch()
  const leaving = logOut(held.send)
  await readHealth(undefined, (async () => problem(401, "Not logged in", "no session")) as typeof fetch)
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
  await logIn({ user: "bob", password: "a long enough passphrase" }, (async () =>
    json({ ...BOB, csrf: "token-2" })) as typeof fetch)
  assert.equal(held.calls[0]?.init.signal?.aborted, true)
  held.answer(new Response(null, { status: 204 }))
  await leaving
  assert.deepEqual(session.state(), { kind: "active", session: { identity: BOB, csrf: "token-2" } })
})

test("a logout stopped by a newer login is superseded, and keeps the newer session", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  // As fetch does, the stub refuses a signal that was aborted before the call.
  const leaving = logOut(stalledFetch().send)
  session.clear()
  await logIn({ user: "bob", password: "a long enough passphrase" }, (async () =>
    json({ ...BOB, csrf: "token-2" })) as typeof fetch)
  const result = await leaving
  assert.ok(!result.ok)
  assert.equal(result.problem.type, SUPERSEDED_PROBLEM_TYPE)
  assert.deepEqual(session.state(), { kind: "active", session: { identity: BOB, csrf: "token-2" } })
})

// The user goes Back from the dashboard to the login page while logged in.
// The answer to the new login replaces the cookie even if the login then
// stops or fails. So the store must not keep the old token.
test("a login or setup ends the stored session before its request goes out", async () => {
  for (const start of [
    (send: typeof fetch) => logIn({ user: "bob", password: "a long enough passphrase" }, send),
    (send: typeof fetch) => setUp({ token: "aa11.bb22", user: "bob", password: "a long enough passphrase" }, send),
  ]) {
    session.set({ identity: ADMIN, csrf: "token-1" })
    let during: session.SessionState | undefined
    const held = heldFetch()
    const pending = start(((input: RequestInfo | URL, init?: RequestInit) => {
      during = session.state()
      return held.send(input, init)
    }) as typeof fetch)
    await held.nextCall()
    assert.deepEqual(during, { kind: "none", reason: "start" })
    stopSessionCalls()
    held.answer(json({ ...BOB, csrf: "token-2" }))
    await pending
    assert.deepEqual(session.state(), { kind: "none", reason: "start" })
  }
})

test("a failed login after Back leaves the store empty, not the old session", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const result = await logIn({ user: "bob", password: "a long enough passphrase" }, (async () =>
    json({ ...BOB, role: "owner", csrf: "token-2" })) as typeof fetch)
  assert.ok(!result.ok)
  assert.deepEqual(session.state(), { kind: "none", reason: "start" })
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

// A login in another tab replaced the cookie. The token of this tab is old,
// and the server refuses it. The session of this tab is over all the same.
test("logOut takes a 403 that refuses the forgery token as done, with the reason logout", async () => {
  setUnauthorizedHandler(session.clear)
  session.set({ identity: ADMIN, csrf: "token-1" })
  const result = await logOut((async () => forgeryRefusal()) as typeof fetch)
  assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
  assert.deepEqual(session.state(), { kind: "none", reason: "logout" })
})

// The login, the setup and the log out run as mutations of the cache of queries. Their variables
// hold a password, so a login and a setup leave the cache as they settle, saved or refused.
const PASSWORD = "a long enough passphrase"

test("a login runs as a mutation, fills the store, and leaves the cache with its password", async () => {
  const client = makeQueryClient()
  const { calls, send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1" }))
  const login = new MutationObserver(client, logInChange(send))
  const answer = await login.mutate({ user: "alice", password: PASSWORD })
  assert.deepEqual(answer, { ok: true, data: ADMIN, etag: undefined })
  assert.equal(calls[0]?.init.method, "POST")
  assert.deepEqual(session.state(), { kind: "active", session: { identity: ADMIN, csrf: "token-1" } })
  assert.equal(client.getMutationCache().getAll().length, 0)
})

test("a refused login and a setup leave the cache with their passwords too", async () => {
  const client = makeQueryClient()
  const refused = stubFetch(() => problem(401, "Unauthorized", "wrong password"))
  const answer = await new MutationObserver(client, logInChange(refused.send)).mutate({ user: "alice", password: "x" })
  assert.equal(answer.ok, false)
  assert.equal(session.get(), null)
  assert.equal(client.getMutationCache().getAll().length, 0)
  const made = stubFetch(() => json(ADMIN))
  const setup = new MutationObserver(client, setUpChange(made.send))
  assert.deepEqual(await setup.mutate({ token: "aa11.bb22", user: "alice", password: PASSWORD }), {
    ok: true,
    data: ADMIN,
    etag: undefined,
  })
  assert.equal(made.calls[0]?.url, "/api/setup")
  assert.equal(session.get(), null)
  assert.equal(client.getMutationCache().getAll().length, 0)
})

test("a log out runs as a mutation, and clears the store", async () => {
  const client = makeQueryClient()
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const answer = await new MutationObserver(client, logOutChange(send)).mutate()
  assert.equal(answer.ok, true)
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(session.get(), null)
})

test("the login and the read of the session keep the rights, and drop those of another shape", async () => {
  const rights = {
    admin: false,
    sections: [{ section: "history", level: "modify" }],
    zones: [{ zone: "home.lan.", level: "view" }],
  }
  await logIn({ user: "bob", password: "x" }, stubFetch(() => json({ ...BOB, csrf: "t", rights })).send)
  assert.deepEqual(session.get()?.rights, rights)
  session.clear()
  await readSession(cache, stubFetch(() => json({ ...BOB, csrf: "t", rights })).send)
  assert.deepEqual(session.get()?.rights, rights)
  // An entry without its two words goes, and the others stay.
  const odd = {
    admin: false,
    sections: [null, "zones", { section: "zones" }, ...rights.sections],
    zones: [7, ...rights.zones],
  }
  session.clear()
  await logIn({ user: "bob", password: "x" }, stubFetch(() => json({ ...BOB, csrf: "t", rights: odd })).send)
  assert.deepEqual(session.get()?.rights, rights)
  session.clear()
  await logIn(
    { user: "bob", password: "x" },
    stubFetch(() => json({ ...BOB, csrf: "t", rights: { ...rights, zones: undefined } })).send,
  )
  assert.deepEqual(session.get()?.rights, { ...rights, zones: [] })
  for (const other of [null, "all", { admin: "yes", sections: [] }, { admin: true }]) {
    session.clear()
    await logIn({ user: "bob", password: "x" }, stubFetch(() => json({ ...BOB, csrf: "t", rights: other })).send)
    assert.equal(session.get()?.rights, undefined)
  }
})

// The rights are read again after a refusal for a missing right.
const CACHE = { admin: false, sections: [{ section: "cache", level: "view" }], zones: [] }
const NO_RIGHTS = { admin: false, sections: [], zones: [] }
const REFUSAL = "GET /api/cache /problems/forbidden"

function bobWith(rights: session.Rights): number {
  session.set({ identity: BOB, rights, csrf: "t" })
  return session.generation()
}

test("readRightsAgain puts the new rights in the store and keeps the generation", async () => {
  const generation = bobWith(CACHE)
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "t", rights: NO_RIGHTS }))
  await readRightsAgain(generation, REFUSAL, send)
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    ["GET /api/session"],
  )
  assert.deepEqual(session.get()?.rights, NO_RIGHTS)
  assert.equal(session.generation(), generation)
  assert.equal(session.state().kind, "active")
})

test("the same refusal reads the session once while the rights stay, and again after they change", async () => {
  const generation = bobWith(CACHE)
  let rights: session.Rights = CACHE
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "t", rights }))
  const before = session.get()
  for (let poll = 0; poll < 5; poll += 1) await readRightsAgain(generation, REFUSAL, send)
  assert.equal(calls.length, 1)
  assert.equal(session.get(), before, "the same answer changed the store")
  // Another request that the server refuses is a new sign of other rights.
  rights = NO_RIGHTS
  await readRightsAgain(generation, "GET /api/clients /problems/forbidden", send)
  assert.equal(calls.length, 2)
  assert.deepEqual(session.get()?.rights, NO_RIGHTS)
  for (let poll = 0; poll < 5; poll += 1) await readRightsAgain(generation, REFUSAL, send)
  assert.equal(calls.length, 3)
})

test("the refusals of one poll share one read of the session", async () => {
  const generation = bobWith(CACHE)
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "t", rights: CACHE }))
  const all = ["a", "b", "c", "a"].map((path) => readRightsAgain(generation, path, send))
  await Promise.all(all)
  await readRightsAgain(generation, "b", send)
  assert.equal(calls.length, 1)
})

test("a refusal of an older session, or with no session, reads nothing", async () => {
  const old = bobWith(CACHE)
  bobWith(CACHE)
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "t", rights: NO_RIGHTS }))
  await readRightsAgain(old, REFUSAL, send)
  session.clear()
  await readRightsAgain(session.generation(), REFUSAL, send)
  assert.equal(calls.length, 0)
})

test("a read of the rights that fails keeps the session, and the next refusal reads again", async () => {
  const generation = bobWith(CACHE)
  const failing = stubFetch(() => problem(503, "Busy", "the accounts are busy"))
  await readRightsAgain(generation, REFUSAL, failing.send)
  assert.deepEqual(session.get()?.rights, CACHE)
  assert.equal(session.state().kind, "active")
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "t", rights: NO_RIGHTS }))
  await readRightsAgain(generation, REFUSAL, send)
  assert.equal(calls.length, 1)
  assert.deepEqual(session.get()?.rights, NO_RIGHTS)
})

test("a second read that finds another account, or no session, ends the session", async () => {
  await readRightsAgain(bobWith(CACHE), REFUSAL, stubFetch(() => json({ ...ADMIN, csrf: "t" })).send)
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
  setUnauthorizedHandler(session.clear)
  try {
    await readRightsAgain(bobWith(CACHE), REFUSAL, stubFetch(() => problem(401, "Unauthorized", "no session")).send)
  } finally {
    setUnauthorizedHandler(null)
  }
  assert.deepEqual(session.state(), { kind: "none", reason: "expired" })
})

test("new rights that come while the user logs out keep the mark of the logout", async () => {
  const generation = bobWith(CACHE)
  session.beginLogout()
  await readRightsAgain(generation, REFUSAL, stubFetch(() => json({ ...BOB, csrf: "t", rights: NO_RIGHTS })).send)
  assert.equal(session.state().kind, "leaving")
  assert.deepEqual(session.get()?.rights, NO_RIGHTS)
})

test("the client names a refusal for a missing right, and no other 403", async () => {
  const refusals: string[] = []
  const generation = bobWith(CACHE)
  setForbiddenHandler((sentUnder, refusal) => void refusals.push(`${sentUnder === generation} ${refusal}`))
  const refuse = (type: string, status = 403) =>
    new Response(JSON.stringify({ type, title: "No", status }), {
      status,
      headers: { "content-type": "application/problem+json" },
    })
  try {
    for (const type of ["forbidden", "not-permitted", "needs-admin", "proof-needed", "forgery-token"]) {
      const answer = await readHealth(undefined, stubFetch(() => refuse(`/problems/${type}`)).send)
      // The caller still reads the body that the handler read.
      assert.equal(answer.ok ? "" : answer.problem.type, `/problems/${type}`)
    }
    await readHealth(undefined, stubFetch(() => refuse("/problems/forbidden", 404)).send)
  } finally {
    setForbiddenHandler(null)
  }
  assert.deepEqual(refusals, [
    "true GET /api/health /problems/forbidden",
    "true GET /api/health /problems/not-permitted",
  ])
})

test("readOwnRights reads each time, and an answer from before a change never replaces a newer one", async () => {
  const generation = bobWith(CACHE)
  const held = heldFetch()
  const refusal = readRightsAgain(generation, REFUSAL, held.send)
  await held.nextCall()
  const newer = stubFetch(() => json({ ...BOB, csrf: "t", rights: NO_RIGHTS }))
  await readOwnRights(newer.send)
  assert.deepEqual(session.get()?.rights, NO_RIGHTS)
  held.answer(json({ ...BOB, csrf: "t", rights: CACHE }))
  await refusal
  assert.deepEqual(session.get()?.rights, NO_RIGHTS)
  await readOwnRights(newer.send)
  assert.equal(newer.calls.length, 2)
  assert.equal(session.generation(), generation)
  session.clear()
  await readOwnRights(newer.send)
  assert.equal(newer.calls.length, 2)
})

test("a login keeps the count of wrong codes, also over a second read of the session, until it closes", async () => {
  const { send } = stubFetch(() => json({ ...ADMIN, csrf: "token-1", wrong_codes_before: 4 }))
  await logIn({ user: "alice", password: "a long enough passphrase", code: "123456" }, send)
  assert.equal(session.get()?.wrongCodesBefore, 4)
  // The read of the session has no count, and gives other rights.
  const read = stubFetch(() => json({ ...ADMIN, csrf: "token-1", rights: { admin: true, sections: [], zones: [] } }))
  await readOwnRights(read.send)
  assert.equal(session.get()?.rights?.admin, true)
  assert.equal(session.get()?.wrongCodesBefore, 4)
  session.closeWrongCodes()
  assert.equal(session.get()?.wrongCodesBefore, undefined)
  assert.equal(session.get()?.csrf, "token-1")
})

const factor = () => [session.get()?.secondFactorSince, session.get()?.recoveryCodesLeft]

test("a login and each read of the session say whether a second factor is on, and how many codes are left", async () => {
  for (const left of [10, 0]) {
    const on = { ...ADMIN, csrf: "token-1", second_factor_since: 1789137416, recovery_codes_left: left }
    await logIn({ user: "alice", password: "a long enough passphrase", code: "123456" }, stubFetch(() => json(on)).send)
    assert.deepEqual(factor(), [1789137416, left])
    // Another browser took the factor away.
    assert.equal(await readOwnRights(stubFetch(() => json({ ...ADMIN, csrf: "token-1" })).send), "read")
    assert.deepEqual(factor(), [undefined, undefined])
    // Another browser turned one on.
    assert.equal(await readOwnRights(stubFetch(() => json(on)).send), "read")
    assert.deepEqual(factor(), [1789137416, left])
  }
  // The next login, of an account with no factor, does not get it.
  const { send } = stubFetch(() => json(ADMIN))
  await logIn({ user: "alice", password: "a long enough passphrase" }, send)
  assert.equal("recoveryCodesLeft" in (session.get() ?? {}), false)
})

test("a second read of the session says whether it worked, failed or found no session", async () => {
  session.set({ identity: BOB, csrf: "t" })
  assert.equal(await readOwnRights(stubFetch(() => json({ ...BOB, csrf: "t" })).send), "read")
  assert.equal(await readOwnRights(stubFetch(() => problem(503, "Busy", "the accounts are busy")).send), "failed")
  assert.equal(await readOwnRights(stubFetch(() => problem(401, "Unauthorized", "no session")).send), "ended")
  assert.equal(await readOwnRights(stubFetch(() => json({ ...ADMIN, csrf: "t" })).send), "ended")
  assert.equal(await readOwnRights(stubFetch(() => json(BOB)).send), "ended")
})

test("a login with no count of wrong codes, or with 0 or a text, has none", async () => {
  for (const extra of [{}, { wrong_codes_before: 0 }, { wrong_codes_before: "4" }]) {
    const { send } = stubFetch(() => json({ ...ADMIN, ...extra }))
    await logIn({ user: "alice", password: "a long enough passphrase" }, send)
    assert.equal("wrongCodesBefore" in (session.get() ?? {}), false)
  }
})

test("a session that must turn a second factor on says so after a login, a reload and a new read", async () => {
  const shut = { ...BOB, csrf: "t", rights: NO_RIGHTS, must_enroll: true }
  await logIn({ user: "bob", password: "p" }, stubFetch(() => json(shut)).send)
  assert.equal(session.get()?.mustEnroll, true)
  session.clear()
  await readSession(cache, stubFetch(() => json(shut)).send)
  assert.equal(session.get()?.mustEnroll, true)
  // Only the word true shuts the console. An older server sends nothing.
  for (const word of [false, undefined, "true", 1]) {
    const generation = bobWith(CACHE)
    await readRightsAgain(generation, null, stubFetch(() => json({ ...shut, must_enroll: word })).send)
    assert.equal(session.get()?.mustEnroll, undefined, String(word))
  }
})

// Break: keep the refusal in the list of the explained ones.
test("a refusal for a missing second factor reads the session each time, with no memory", async () => {
  const generation = bobWith(CACHE)
  let shut = false
  const { calls, send } = stubFetch(() => json({ ...BOB, csrf: "t", rights: CACHE, must_enroll: shut }))
  await readRightsAgain(generation, null, send)
  assert.equal(session.get()?.mustEnroll, undefined)
  shut = true
  await readRightsAgain(generation, null, send)
  assert.equal(calls.length, 2)
  assert.equal(session.get()?.mustEnroll, true)
  assert.equal(session.generation(), generation)
})
