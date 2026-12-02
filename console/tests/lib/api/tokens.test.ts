import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { createToken, readTokens, revokeToken } from "../../../lib/api/tokens.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const VIEWER = { id: "3", user: "eve", role: "viewer" as const }

afterEach(() => {
  setUnauthorizedHandler(null)
  session.clear()
})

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
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readTokens(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readTokens gives a network problem when fetch fails", async () => {
  const send = (async () => {
    throw new TypeError("Failed to fetch")
  }) as typeof fetch
  const result = await readTokens(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

const PASSWORD = "the password of eve"

test("createToken with a label sends POST /api/tokens with the forgery token and { label, password }, and a 201 is a success", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(CREATED, 201))
  const result = await createToken("a dashboard", PASSWORD, send)
  assert.equal(calls[0]?.url, "/api/tokens")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { label: "a dashboard", password: PASSWORD })
  assert.deepEqual(result, { ok: true, data: CREATED, etag: undefined })
})

for (const label of [undefined, ""]) {
  test(`createToken with no label (${JSON.stringify(label)}) sends the password alone`, async () => {
    const { calls, send } = stubFetch(() => json(CREATED, 201))
    const result = await createToken(label, PASSWORD, send)
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { password: PASSWORD })
    assert.equal(headersOf(calls[0]).get("content-type"), "application/json")
    assert.ok(result.ok)
  })
}

// The 401 of a password that is not the one of the account. The server names the field.
const WRONG_PASSWORD = {
  type: "/problems/unauthenticated",
  title: "That is not the password of your account",
  detail: "a new token needs the current password of the account that it acts as",
  setting: "password",
}

// Counts the runs of the handler of an ended session.
function countEnded(): { ended: () => number } {
  let count = 0
  setUnauthorizedHandler(() => {
    count += 1
  })
  return { ended: () => count }
}

test("a 401 to createToken that names the setting password gives its problem and keeps the session", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { ended } = countEnded()
  const { send } = stubFetch(() => problem(401, WRONG_PASSWORD))
  const result = await createToken("a dashboard", "wrong", send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 401)
  assert.equal(result.problem.setting, "password")
  assert.equal(result.problem.title, WRONG_PASSWORD.title)
  assert.equal(ended(), 0)
})

test("a 400 password-needed to createToken gives its problem with the setting password and keeps the session", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { ended } = countEnded()
  const needed = {
    type: "/problems/password-needed",
    title: "A new token needs your password",
    detail: "send the current password of your account as `password` in a JSON body",
    setting: "password",
  }
  const { send } = stubFetch(() => problem(400, needed))
  const result = await createToken(undefined, "", send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 400)
  assert.equal(result.problem.type, needed.type)
  assert.equal(result.problem.setting, "password")
  assert.equal(ended(), 0)
})

// A session that ended, or an account whose password changed while the token was made: the
// session of the console is over, as on every other route.
const ENDED_401 = [
  ["an ended session", { type: "/problems/unauthenticated", title: "Unauthenticated" }],
  [
    "an account that changed",
    {
      type: "/problems/unauthenticated",
      title: "Your account changed while the token was made",
      detail: "the password of the account changed, or the account went, so no token was made",
    },
  ],
  ["another setting", { type: "/problems/unauthenticated", title: "Unauthenticated", setting: "label" }],
] as const

for (const [name, body] of ENDED_401) {
  test(`a 401 to createToken of ${name}, with no setting password, ends the session`, async () => {
    session.set({ identity: VIEWER, csrf: "token-1" })
    const { ended } = countEnded()
    const { send } = stubFetch(() => problem(401, body))
    const result = await createToken("a dashboard", PASSWORD, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.title, body.title)
    assert.equal(ended(), 1)
  })
}

test("a 401 to createToken with no problem document ends the session", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { ended } = countEnded()
  const { send } = stubFetch(() => new Response("no", { status: 401 }))
  const result = await createToken(undefined, PASSWORD, send)
  assert.ok(!result.ok)
  assert.equal(ended(), 1)
})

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
    (send: typeof fetch) => createToken("x".repeat(201), PASSWORD, send),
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
