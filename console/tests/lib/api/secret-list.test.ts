// The read of the list of every secret of the server. A wrong "Not set" can make somebody set a secret again
// that is there, so one entry that does not read fails the whole list.
import assert from "node:assert/strict"
import { test } from "node:test"

import { BAD_BODY_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { readSecretList } from "../../../lib/api/secret-list.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"
import { SECRET_LIST } from "../../fixtures/secret-list.ts"

test("readSecretList sends GET /api/secrets and gives the entries in the order of the server", async () => {
  const { calls, send } = stubFetch(() => json({ secrets: SECRET_LIST }))
  const result = await readSecretList(undefined, send)
  assert.equal(calls.length, 1)
  assert.equal(calls[0]?.url, "/api/secrets")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: SECRET_LIST, etag: undefined })
})

test("readSecretList passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readSecretList(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("an entry with null in place of an absent field reads", async () => {
  const entry = { ...SECRET_LIST[0], changed_at: null, reason: null, command: null }
  const { send } = stubFetch(() => json({ secrets: [entry] }))
  assert.equal((await readSecretList(undefined, send)).ok, true)
})

test("an answer with no list, or with one entry that is not one, is a bad body", async () => {
  const good = SECRET_LIST[0]
  const bodies: unknown[] = [
    {},
    { secrets: null },
    { secrets: "x" },
    ...[null, 7, { ...good, name: 7 }, { ...good, scope: undefined }, { ...good, set: "yes" }].map((bad) => ({
      secrets: [good, bad],
    })),
    { secrets: [good, { ...good, readable: undefined }] },
    { secrets: [good, { ...good, changed_at: "2026" }] },
    { secrets: [good, { ...good, reason: 7 }] },
    { secrets: [good, { ...good, command: {} }] },
  ]
  for (const body of bodies) {
    const { send } = stubFetch(() => json(body))
    const result = await readSecretList(undefined, send)
    assert.equal(result.ok, false, JSON.stringify(body))
    if (!result.ok) assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  }
})

test("a refusal gives the problem of the server", async () => {
  const { send } = stubFetch(() => problem(503, { type: "/problems/unavailable", title: "Busy" }))
  const result = await readSecretList(undefined, send)
  assert.equal(!result.ok && result.problem.status, 503)
})
