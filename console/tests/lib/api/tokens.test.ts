import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { setUnauthorizedHandler } from "../../../lib/api/client.ts"
import { NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { createAccountToken, createToken, readTokens, revokeToken } from "../../../lib/api/tokens.ts"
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

test("createToken with a label sends POST /api/tokens with the forgery token and { label, proof }, and a 201 is a success", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(CREATED, 201))
  const result = await createToken({ label: "a dashboard", days: null, proof: { password: PASSWORD } }, send)
  assert.equal(calls[0]?.url, "/api/tokens")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { label: "a dashboard", proof: { password: PASSWORD } })
  assert.deepEqual(result, { ok: true, data: CREATED, etag: undefined })
})

for (const label of [undefined, ""]) {
  test(`createToken with no label (${JSON.stringify(label)}) sends the proof alone`, async () => {
    const { calls, send } = stubFetch(() => json(CREATED, 201))
    const result = await createToken({ label, days: null, proof: { password: PASSWORD } }, send)
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { proof: { password: PASSWORD } })
    assert.equal(headersOf(calls[0]).get("content-type"), "application/json")
    assert.ok(result.ok)
  })
}

test("createToken sends the number of days, and nothing about the end for a token with none", async () => {
  for (const [days, body] of [
    [1, { expires_in_days: 1, proof: { password: PASSWORD } }],
    [3650, { expires_in_days: 3650, proof: { password: PASSWORD } }],
    [null, { proof: { password: PASSWORD } }],
  ] as const) {
    const { calls, send } = stubFetch(() => json({ ...CREATED, expires_at: 1_760_086_400 }))
    const result = await createToken({ days, proof: { password: PASSWORD } }, send)
    assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), body)
    assert.ok(result.ok && result.data.expires_at === 1_760_086_400)
  }
})

// The 401 of a password that is not the one of the account. The server names the field.
const WRONG_PASSWORD = {
  type: "/problems/unauthenticated",
  title: "That is not the password of your account",
  detail: "a new token needs the current password of the account that it acts as",
  setting: "proof",
}

// Counts the runs of the handler of an ended session.
function countEnded(): { ended: () => number } {
  let count = 0
  setUnauthorizedHandler(() => {
    count += 1
  })
  return { ended: () => count }
}

test("a 401 to createToken that names the setting proof gives its problem and keeps the session", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { ended } = countEnded()
  const { send } = stubFetch(() => problem(401, WRONG_PASSWORD))
  const result = await createToken({ label: "a dashboard", days: 90, proof: { password: "wrong" } }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 401)
  assert.equal(result.problem.setting, "proof")
  assert.equal(result.problem.title, WRONG_PASSWORD.title)
  assert.equal(ended(), 0)
})

test("a 403 proof-needed to createToken gives its problem with the setting proof and keeps the session", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { ended } = countEnded()
  const needed = {
    type: "/problems/proof-needed",
    title: "This needs your password again",
    detail: "send the current password of your account as `proof`",
    setting: "proof",
  }
  const { send } = stubFetch(() => problem(403, needed))
  const result = await createToken({ days: 90 }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 403)
  assert.equal(result.problem.type, needed.type)
  assert.equal(result.problem.setting, "proof")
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
  test(`a 401 to createToken of ${name}, with no setting proof, ends the session`, async () => {
    session.set({ identity: VIEWER, csrf: "token-1" })
    const { ended } = countEnded()
    const { send } = stubFetch(() => problem(401, body))
    const result = await createToken({ label: "a dashboard", days: null, proof: { password: PASSWORD } }, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.title, body.title)
    assert.equal(ended(), 1)
  })
}

test("a 401 to createToken with no problem document ends the session", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { ended } = countEnded()
  const { send } = stubFetch(() => new Response("no", { status: 401 }))
  const result = await createToken({ days: 90, proof: { password: PASSWORD } }, send)
  assert.ok(!result.ok)
  assert.equal(ended(), 1)
})

test("createAccountToken sends POST to the path of the account, with the id encoded and the password of the user", async () => {
  session.set({ identity: VIEWER, csrf: "token-1" })
  const { calls, send } = stubFetch(() => json(CREATED))
  const result = await createAccountToken(
    "b4/7 0",
    { label: "a script", days: 90, proof: { password: PASSWORD } },
    send,
  )
  assert.equal(calls[0]?.url, "/api/accounts/b4%2F7%200/tokens")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), {
    label: "a script",
    expires_in_days: 90,
    proof: { password: PASSWORD },
  })
  assert.deepEqual(result, { ok: true, data: CREATED, etag: undefined })
})

test("a 401 to createAccountToken keeps the session with the setting proof, and ends it with none", async () => {
  for (const [body, count] of [
    [WRONG_PASSWORD, 0],
    [{ type: "/problems/unauthenticated", title: "Unauthenticated" }, 1],
  ] as const) {
    session.set({ identity: VIEWER, csrf: "token-1" })
    const { ended } = countEnded()
    const { send } = stubFetch(() => problem(401, body))
    const result = await createAccountToken("7", { days: null, proof: { password: "wrong" } }, send)
    assert.ok(!result.ok)
    assert.equal(ended(), count)
  }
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
    (send: typeof fetch) => createToken({ label: "x".repeat(201), days: 90, proof: { password: PASSWORD } }, send),
  ],
  [
    "createToken",
    422,
    {
      type: "/problems/invalid-expiry",
      title: "That is not a time a token can last",
      setting: "expires_in_days",
    },
    (send: typeof fetch) => createToken({ days: 4000, proof: { password: PASSWORD } }, send),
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
