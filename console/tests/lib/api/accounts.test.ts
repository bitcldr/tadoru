import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import {
  changeAccount,
  createAccount,
  readAccountHistory,
  readAccounts,
  removeAccount,
  setPassword,
} from "../../../lib/api/accounts.ts"
import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import * as session from "../../../lib/session/store.ts"
import { type Call, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const ADMIN = { id: "1", user: "dana", role: "admin" as const }

afterEach(() => {
  session.clear()
  setUnauthorizedHandler(null)
})

function bodyOf(call: Call | undefined): unknown {
  assert.ok(call, "fetch was not called")
  return call.init.body === undefined ? undefined : JSON.parse(String(call.init.body))
}

const ROW = {
  id: "a/b 7",
  name: "bob",
  role: "operator",
  display: "Bob Smith",
  can_log_in: false,
  created_at: 1_760_000_000,
  updated_at: 1_760_000_000,
}

const CHANGE = {
  seq: 42,
  at: 1_760_000_100,
  actor: "1",
  actor_name: "dana",
  action: "create",
  account: "a/b 7",
  name: "bob",
  detail: "operator",
}

test("readAccounts sends GET /api/accounts and gives the rows", async () => {
  const { calls, send } = stubFetch(() => json([ROW]))
  const result = await readAccounts(undefined, send)
  assert.equal(calls[0]?.url, "/api/accounts")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: [ROW], etag: undefined })
})

test("readAccounts passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readAccounts(controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("readAccounts gives a network problem when fetch fails", async () => {
  const send = (async () => {
    throw new TypeError("Failed to fetch")
  }) as typeof fetch
  const result = await readAccounts(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

test("createAccount sends POST /api/accounts with the forgery token and the body, and a 201 is a success", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(ROW, 201))
  const account = { name: "bob", role: "operator", display: "Bob Smith" }
  const result = await createAccount(account, send)
  assert.equal(calls[0]?.url, "/api/accounts")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(headersOf(calls[0]).get("content-type"), "application/json")
  assert.deepEqual(bodyOf(calls[0]), account)
  assert.deepEqual(result, { ok: true, data: ROW, etag: undefined })
})

test("changeAccount sends PATCH to the path of the account, with the id encoded, and the body", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const changed = { ...ROW, display: null }
  const { calls, send } = stubFetch(() => json(changed))
  const result = await changeAccount("a/b 7", { display: "" }, send)
  assert.equal(calls[0]?.url, "/api/accounts/a%2Fb%207")
  assert.equal(calls[0]?.init.method, "PATCH")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), { display: "" })
  assert.deepEqual(result, { ok: true, data: changed, etag: undefined })
})

test("removeAccount sends DELETE to the path of the account with no body, and a 204 is a success", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const result = await removeAccount("a/b 7", send)
  assert.equal(calls[0]?.url, "/api/accounts/a%2Fb%207")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body, undefined)
  assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
})

test("readAccountHistory sends GET /api/accounts/history and gives the rows", async () => {
  const { calls, send } = stubFetch(() => json([CHANGE]))
  const result = await readAccountHistory({}, undefined, send)
  assert.equal(calls[0]?.url, "/api/accounts/history")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: [CHANGE], etag: undefined })
})

test("readAccountHistory asks for the page below a seq with before and limit", async () => {
  const { calls, send } = stubFetch(() => json([]))
  const result = await readAccountHistory({ before: 38, limit: 200 }, undefined, send)
  assert.equal(calls[0]?.url, "/api/accounts/history?before=38&limit=200")
  assert.deepEqual(result, { ok: true, data: [], etag: undefined })
  await readAccountHistory({ limit: 200 }, undefined, send)
  assert.equal(calls[1]?.url, "/api/accounts/history?limit=200")
})

test("readAccountHistory gives the problem of a 400 for a bad page", async () => {
  const body = {
    type: "/problems/bad-request",
    title: "The request cannot be read",
    detail: "limit: 0 is outside 1 to 1000",
  }
  const { send } = stubFetch(() => problem(400, body))
  const result = await readAccountHistory({ limit: 0 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 400)
  assert.equal(result.problem.type, "/problems/bad-request")
  assert.equal(result.problem.detail, body.detail)
})

test("readAccountHistory passes its signal to fetch", async () => {
  const { calls, send } = heldFetch()
  const controller = new AbortController()
  void readAccountHistory({}, controller.signal, send)
  await Promise.resolve()
  assert.equal(calls[0]?.init.signal, controller.signal)
})

test("setPassword sends PUT to the password path of the account, with the id encoded, and a 204 is a success", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  const password = { password: "a long new password", current: "the old password" }
  const result = await setPassword("a/b 7", password, send)
  assert.equal(calls[0]?.url, "/api/accounts/a%2Fb%207/password")
  assert.equal(calls[0]?.init.method, "PUT")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), password)
  assert.deepEqual(result, { ok: true, data: undefined, etag: undefined })
})

test("setPassword sends no current when the admin sets the password of another account", async () => {
  const { calls, send } = stubFetch(() => new Response(null, { status: 204 }))
  await setPassword("2", { password: "a long new password" }, send)
  assert.deepEqual(bodyOf(calls[0]), { password: "a long new password" })
})

test("a 401 to setPassword gives its problem and does not call the handler of an ended session", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  let ended = 0
  setUnauthorizedHandler(() => {
    ended += 1
  })
  const { send } = stubFetch(() =>
    problem(401, {
      type: "/problems/unauthenticated",
      title: "Unauthenticated",
      detail: "That is not the password being replaced",
    }),
  )
  const result = await setPassword("1", { password: "a long new password", current: "wrong" }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 401)
  assert.equal(result.problem.detail, "That is not the password being replaced")
  assert.equal(ended, 0)
})

test("a 401 to setPassword with no current password ends the session", async () => {
  // An admin who sets the password of another account sends no current
  // password, so a 401 can only mean that the session of the admin ended.
  session.set({ identity: ADMIN, csrf: "token-1" })
  let ended = 0
  setUnauthorizedHandler(() => {
    ended += 1
  })
  const { send } = stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "Unauthenticated" }))
  const result = await setPassword("2", { password: "a long new password" }, send)
  assert.ok(!result.ok)
  assert.equal(ended, 1)
})

test("a 401 to another account route calls the handler of an ended session", async () => {
  let ended = 0
  setUnauthorizedHandler(() => {
    ended += 1
  })
  const { send } = stubFetch(() => problem(401, { type: "/problems/unauthenticated", title: "Unauthenticated" }))
  await readAccounts(undefined, send)
  assert.equal(ended, 1)
})

const FORBIDDEN = { type: "/problems/forbidden", title: "Forbidden" }
const NOT_FOUND = { type: "/problems/not-found", title: "Not found" }
const INVALID = { type: "/problems/invalid-account", title: "Invalid account", detail: "the name holds a space" }

const CASES = [
  ["createAccount", 403, FORBIDDEN, (send: typeof fetch) => createAccount({ name: "bob", role: "viewer" }, send)],
  [
    "createAccount",
    409,
    { type: "/problems/refused", title: "Refused" },
    (send: typeof fetch) => createAccount({ name: "bob", role: "viewer" }, send),
  ],
  ["createAccount", 422, INVALID, (send: typeof fetch) => createAccount({ name: "b b", role: "viewer" }, send)],
  ["changeAccount", 404, NOT_FOUND, (send: typeof fetch) => changeAccount("9", { role: "viewer" }, send)],
  [
    "changeAccount",
    409,
    { type: "/problems/last-administrator", title: "Last administrator" },
    (send: typeof fetch) => changeAccount("1", { role: "viewer" }, send),
  ],
  [
    "changeAccount",
    409,
    { type: "/problems/name-taken", title: "Name taken" },
    (send: typeof fetch) => changeAccount("2", { name: "dana" }, send),
  ],
  ["changeAccount", 422, INVALID, (send: typeof fetch) => changeAccount("2", { name: "B" }, send)],
  ["removeAccount", 404, NOT_FOUND, (send: typeof fetch) => removeAccount("9", send)],
  [
    "removeAccount",
    409,
    { type: "/problems/last-administrator", title: "Last administrator" },
    (send: typeof fetch) => removeAccount("1", send),
  ],
  ["readAccounts", 403, FORBIDDEN, (send: typeof fetch) => readAccounts(undefined, send)],
  ["readAccountHistory", 403, FORBIDDEN, (send: typeof fetch) => readAccountHistory({}, undefined, send)],
  ["setPassword", 403, FORBIDDEN, (send: typeof fetch) => setPassword("2", { password: "a long new password" }, send)],
  ["setPassword", 404, NOT_FOUND, (send: typeof fetch) => setPassword("9", { password: "a long new password" }, send)],
  [
    "setPassword",
    422,
    { type: "/problems/weak-password", title: "Weak password" },
    (send: typeof fetch) => setPassword("2", { password: "short" }, send),
  ],
] as const

for (const [name, status, body, call] of CASES) {
  test(`${name} gives the problem of a ${status} ${body.type}`, async () => {
    const { send } = stubFetch(() => problem(status, body))
    const result = await call(send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, body.type)
    assert.equal(result.problem.title, body.title)
    if ("detail" in body) assert.equal(result.problem.detail, body.detail)
  })
}
