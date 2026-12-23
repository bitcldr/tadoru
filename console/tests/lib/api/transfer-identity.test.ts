// The routes of the client identity of transfers. The read sends GET and gives the identity, the make
// sends one of the two bodies that the route takes with the forgery token, and an answer without the
// fields of the identity is a bad body.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { BAD_BODY_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { makeTransferIdentity, readTransferIdentity } from "../../../lib/api/transfer-identity.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const ADMIN = { identity: { id: "1", user: "dana", role: "admin" as const }, csrf: "token-1" }
const IDENTITY = {
  certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
  certificate_sha256: "3F:9A:C1",
  not_after: 2_111_360_000,
  not_before: 1_796_000_000,
  public_key_sha256: "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=",
}

afterEach(() => {
  session.clear()
})

test("readTransferIdentity sends GET /api/node/transfer-identity and gives the identity", async () => {
  const { calls, send } = stubFetch(() => json(IDENTITY))
  const result = await readTransferIdentity(undefined, send)
  assert.equal(calls[0]?.url, "/api/node/transfer-identity")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: IDENTITY, etag: undefined })
})

test("readTransferIdentity passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readTransferIdentity(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readTransferIdentity gives the problem of a 404 and of a 503 busy", async () => {
  for (const [status, type] of [
    [404, "/problems/transfer-identity-absent"],
    [503, "/problems/transfer-identity-busy"],
  ] as const) {
    const { send } = stubFetch(() => problem(status, { type, title: "No identity" }))
    const result = await readTransferIdentity(undefined, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.type, type)
    assert.equal(result.problem.status, status)
  }
})

test("readTransferIdentity takes a 200 without the pin or a date for a bad body", async () => {
  for (const body of [{ ...IDENTITY, public_key_sha256: undefined }, { ...IDENTITY, not_after: "2036" }, null]) {
    const { send } = stubFetch(() => json(body))
    const result = await readTransferIdentity(undefined, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  }
})

test("makeTransferIdentity sends {} for a make, and the pin that the caller saw with a replace", async () => {
  session.set(ADMIN)
  const cases = [
    [{ replace: false }, "{}", false],
    [
      { replace: true, pin: IDENTITY.public_key_sha256 },
      `{"replace":true,"pin":"${IDENTITY.public_key_sha256}"}`,
      true,
    ],
    // Null names an identity that does not read, and goes as null, never as a member left out.
    [{ replace: true, pin: null }, '{"replace":true,"pin":null}', true],
  ] as const
  for (const [ask, body, replaced] of cases) {
    const { calls, send } = stubFetch(() => json({ ...IDENTITY, replaced }, 201))
    const result = await makeTransferIdentity(ask, send)
    assert.equal(calls[0]?.url, "/api/node/transfer-identity")
    assert.equal(calls[0]?.init.method, "POST")
    assert.equal(calls[0]?.init.body, body)
    const headers = headersOf(calls[0])
    assert.equal(headers.get("x-csrf-token"), "token-1")
    assert.equal(headers.get("content-type"), "application/json")
    assert.deepEqual(result, { ok: true, data: { ...IDENTITY, replaced }, etag: undefined })
  }
})

test("makeTransferIdentity gives the problem of another identity in force", async () => {
  session.set(ADMIN)
  const { send } = stubFetch(() => problem(409, { type: "/problems/transfer-identity-moved", title: "Moved" }))
  const result = await makeTransferIdentity({ replace: true, pin: null }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/transfer-identity-moved")
})

test("makeTransferIdentity takes a 201 without replaced for a bad body", async () => {
  session.set(ADMIN)
  const { send } = stubFetch(() => json(IDENTITY, 201))
  const result = await makeTransferIdentity({ replace: false }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
})
