import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import {
  changeAccount,
  createAccount,
  readAccountHistory,
  readAccounts,
  removeAccount,
  setAccountRights,
  setPassword,
} from "../../../lib/api/accounts.ts"
import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import type { Result } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, type Call, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const PROOF = { password: "the password of dana" }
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
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readAccounts(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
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
  const account = {
    name: "bob",
    role: "operator",
    display: "Bob Smith",
    password: "a long new password",
    proof: PROOF,
  }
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

test("changeAccount turns an account off with disabled alone, and gives the counts of the answer", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const off = { ...ROW, disabled_at: 1_760_000_200, sessions_ended: 2 }
  const { calls, send } = stubFetch(() => json(off))
  const result = await changeAccount("a/b 7", { disabled: true }, send)
  assert.deepEqual(bodyOf(calls[0]), { disabled: true })
  assert.deepEqual(result, { ok: true, data: off, etag: undefined })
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
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readAccountHistory({}, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("setPassword sends PUT to the password path of the account, with the id encoded, and gives the count of the tokens that ended", async () => {
  session.set({ identity: ADMIN, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json({ tokens_ended: 2 }))
  const password = { password: "a long new password", current: "the old password" }
  const result = await setPassword("a/b 7", password, send)
  assert.equal(calls[0]?.url, "/api/accounts/a%2Fb%207/password")
  assert.equal(calls[0]?.init.method, "PUT")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.deepEqual(bodyOf(calls[0]), password)
  assert.deepEqual(result, { ok: true, data: { tokens_ended: 2 }, etag: undefined })
})

test("setPassword sends no current when the admin sets the password of another account", async () => {
  const { calls, send } = stubFetch(() => json({ tokens_ended: 0 }))
  await setPassword("2", { password: "a long new password", proof: PROOF }, send)
  assert.deepEqual(bodyOf(calls[0]), { password: "a long new password", proof: PROOF })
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

// The calls that carry the password of the user as a proof. A 401 that names the proof is a wrong
// password, and every other 401 is an ended session, or an account that changed meanwhile.
const PROVED: [string, (send: typeof fetch) => Promise<Result<unknown>>][] = [
  [
    "createAccount",
    (send) => createAccount({ name: "bob", role: "viewer", password: "a long new password", proof: PROOF }, send),
  ],
  ["changeAccount", (send) => changeAccount("2", { role: "admin", proof: PROOF }, send)],
  ["setPassword", (send) => setPassword("2", { password: "a long new password", proof: PROOF }, send)],
]

for (const [name, send401] of PROVED) {
  for (const [setting, runs] of [
    ["proof", 0],
    [undefined, 1],
    ["name", 1],
  ] as const) {
    test(`a 401 to ${name} that names ${setting ?? "no setting"} ${runs === 0 ? "keeps" : "ends"} the session`, async () => {
      session.set({ identity: ADMIN, csrf: "token-1" })
      let ended = 0
      setUnauthorizedHandler(() => {
        ended += 1
      })
      const body = { type: "/problems/unauthenticated", title: "No", ...(setting && { setting }) }
      const { send } = stubFetch(() => problem(401, body))
      const result = await send401(send)
      assert.ok(!result.ok)
      assert.equal(result.problem.setting, setting)
      assert.equal(ended, runs)
    })
  }
}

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

test("setAccountRights sends the whole set, with the tag of the read exactly as it came", async () => {
  const rights = { sections: [], zones: [{ zone: "home.lan.", level: "modify" as const }] }
  const { calls, send } = stubFetch(() => json({ rights, tag: '"t2"' }))
  const answer = await setAccountRights("a/b", rights, 'W/"t 1"', send)
  assert.equal(answer.ok && answer.data.tag, '"t2"')
  const [call] = calls
  assert.equal(`${call?.init.method} ${call?.url}`, "PUT /api/accounts/a%2Fb/rights")
  assert.equal(call && headersOf(call).get("if-match"), 'W/"t 1"')
  assert.deepEqual(bodyOf(call), rights)
})
