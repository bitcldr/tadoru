// The secret routes of the node. Each route sends
// its method, its path and the forgery token, and a write sends the value in its body alone.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { changePkcs12, clearSecret, readNodeSecrets, writeSecret } from "../../../lib/api/secrets.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, serverTag, stubFetch } from "../../helpers.ts"

const ADMIN = { identity: { id: "1", user: "dana", role: "admin" as const }, csrf: "token-1" }
const SET = { name: "tls_pkcs12_password", set: true, readable: true, changed_at: 1_763_100_000 }
const VALUE = "the password of the file"

afterEach(() => {
  session.clear()
})

test("readNodeSecrets sends GET /api/node/secrets and gives the list", async () => {
  const { calls, send } = stubFetch(() => json({ secrets: [SET] }))
  const result = await readNodeSecrets(undefined, send)
  assert.equal(calls[0]?.url, "/api/node/secrets")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: [SET], etag: undefined })
})

test("readNodeSecrets passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readNodeSecrets(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

// A server without the routes answers 404, and the page hides the rows.
test("readNodeSecrets gives the problem of a 404", async () => {
  const { send } = stubFetch(() => problem(404, { type: "/problems/not-found", title: "Not found" }))
  const result = await readNodeSecrets(undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 404)
})

test("writeSecret sends PUT with the forgery token and the value in the body alone", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json({ reload: "served" }))
  const result = await writeSecret("tls_pkcs12_password", VALUE, send)
  assert.equal(calls[0]?.url, "/api/node/secrets/tls_pkcs12_password")
  assert.equal(calls[0]?.init.method, "PUT")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.equal(String(calls[0]?.init.body), JSON.stringify({ value: VALUE }))
  assert.ok(!calls[0]?.url.includes(encodeURIComponent(VALUE)), "the value is in the address")
  for (const [name, header] of headers) assert.ok(!header.includes(VALUE), `the value is in the header ${name}`)
  assert.deepEqual(result, { ok: true, data: { reload: "served" }, etag: undefined })
})

test("writeSecret gives the problem of a refusal", async () => {
  session.set(ADMIN)
  const refused = { type: "/problems/secret-refused", title: "A running source refused the value", detail: "no" }
  const { send } = stubFetch(() => problem(422, refused))
  const result = await writeSecret("tls_pkcs12_password", VALUE, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/secret-refused")
  assert.equal(result.problem.detail, "no")
})

test("clearSecret sends DELETE with the forgery token and no body", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json({ reload: "none" }))
  const result = await clearSecret("tls_pkcs12_password", send)
  assert.equal(calls[0]?.url, "/api/node/secrets/tls_pkcs12_password")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body ?? null, null)
  assert.deepEqual(result, { ok: true, data: { reload: "none" }, etag: undefined })
})

test("clearSecret gives a network problem when fetch fails", async () => {
  const send = (async () => {
    throw new TypeError("Failed to fetch")
  }) as typeof fetch
  const result = await clearSecret("tls_pkcs12_password", send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, NETWORK_PROBLEM_TYPE)
})

// A 200 that does not hold what the route promises is a bad body, never a success.
test("a 200 with no body, or with the wrong shape, is a bad body for each route", async () => {
  session.set(ADMIN)
  const answers = [
    () => new Response(null, { status: 200 }),
    () => json({}),
    () => json({ secrets: "none", reload: 1 }),
    () => json({ secrets: [null], reload: "failed", reason: 1 }),
    () => json({ secrets: [{ name: "tls_pkcs12_password" }], reload: "failed", reason: 1 }),
  ]
  for (const answer of answers) {
    const { send } = stubFetch(answer)
    const results = [
      await readNodeSecrets(undefined, send),
      await writeSecret("tls_pkcs12_password", VALUE, send),
      await clearSecret("tls_pkcs12_password", send),
    ]
    for (const result of results) {
      assert.ok(!result.ok)
      assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
    }
  }
})

// Each entry must be one secret, and a reason a word. The schema allows a null for changed_at and
// for reason, so a null is no bad body.
test("an entry that is not one secret, or a reason that is not a word, is a bad body", async () => {
  session.set(ADMIN)
  const lists = [
    { secrets: [null] },
    { secrets: [{ name: "tls_pkcs12_password" }] },
    { secrets: [{ ...SET, changed_at: "yesterday" }] },
    { secrets: [{ ...SET, readable: false, reason: 7 }] },
  ]
  for (const body of lists) {
    const result = await readNodeSecrets(undefined, stubFetch(() => json(body)).send)
    assert.ok(!result.ok, JSON.stringify(body))
    assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  }
  const nulls = { secrets: [{ ...SET, changed_at: null, reason: null }] }
  assert.ok((await readNodeSecrets(undefined, stubFetch(() => json(nulls)).send)).ok)
  const bad = await writeSecret(
    "tls_pkcs12_password",
    VALUE,
    stubFetch(() => json({ reload: "failed", reason: 1 })).send,
  )
  assert.ok(!bad.ok && bad.problem.type === BAD_BODY_PROBLEM_TYPE)
  const good = await clearSecret(
    "tls_pkcs12_password",
    stubFetch(() => json({ reload: "failed", reason: "moved" })).send,
  )
  assert.ok(good.ok)
})

const FILE = "/etc/tadoru/tls/next.p12"
const CHANGED = { command: "api:4f1c0e2a9b7d3c51e8a6f402", reload: "served", revision: 12, warnings: [] }

// The file and its password go in one body, with the tag of the read of node.toml, and no key: the
// route refuses one.
test("changePkcs12 sends PUT /api/node/pkcs12 with If-Match, the forgery token and both in the body alone", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json(CHANGED))
  const result = await changePkcs12(FILE, VALUE, serverTag(11), send)
  assert.equal(calls[0]?.url, "/api/node/pkcs12")
  assert.equal(calls[0]?.init.method, "PUT")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("if-match"), serverTag(11))
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.equal(headers.has("idempotency-key"), false)
  assert.equal(String(calls[0]?.init.body), JSON.stringify({ file: FILE, password: VALUE }))
  assert.ok(!calls[0]?.url.includes(encodeURIComponent(VALUE)), "the password is in the address")
  for (const [name, header] of headers) assert.ok(!header.includes(VALUE), `the password is in the header ${name}`)
  assert.deepEqual(result, { ok: true, data: CHANGED, etag: undefined })
})

test("changePkcs12 sends no If-Match without a tag, and gives the problem of a refusal", async () => {
  session.set(ADMIN)
  const refused = { type: "/problems/invalid-configuration", title: "Refused", setting: "tls_pkcs12_file" }
  const { calls, send } = stubFetch(() => problem(422, refused))
  const result = await changePkcs12(FILE, VALUE, undefined, send)
  assert.equal(headersOf(calls[0]).has("if-match"), false)
  assert.ok(!result.ok)
  assert.equal(result.problem.setting, "tls_pkcs12_file")
})

// The command is absent where both were in force already. A null is no bad body. The settings that
// wait for a restart are absent while none waits.
test("an answer of changePkcs12 with no revision, no word of its reload or a bad list of waits is a bad body", async () => {
  session.set(ADMIN)
  for (const body of [
    {},
    { reload: "served" },
    { revision: 12 },
    { ...CHANGED, command: 1 },
    { ...CHANGED, reason: 2 },
    { ...CHANGED, waits_for_restart: "udp_workers" },
    { ...CHANGED, waits_for_restart: [1] },
  ]) {
    const result = await changePkcs12(FILE, VALUE, serverTag(11), stubFetch(() => json(body)).send)
    assert.ok(!result.ok, JSON.stringify(body))
    assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  }
  for (const body of [
    { reload: "served", revision: 12, warnings: [] },
    { ...CHANGED, command: null, reason: null },
    { ...CHANGED, waits_for_restart: ["udp_workers"] },
  ]) {
    assert.ok((await changePkcs12(FILE, VALUE, serverTag(11), stubFetch(() => json(body)).send)).ok)
  }
})
