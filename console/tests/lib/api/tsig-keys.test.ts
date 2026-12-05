// The routes of the shared keys. Each change sends the forgery token, a name with an escape goes
// percent-encoded in the path, and a 201 whose shape does not check is a bad body.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { BAD_BODY_PROBLEM_TYPE, type KeyUse } from "../../../lib/api/problem.ts"
import {
  addTsigKey,
  type NewTsigKey,
  readTsigKeys,
  removeTsigKey,
  TSIG_ALGORITHMS,
  type TsigKeyUse,
} from "../../../lib/api/tsig-keys.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, headersOf, heldFetch, json, problem, readFixture, stubFetch } from "../../helpers.ts"

const ADMIN = { identity: { id: "1", user: "dana", role: "admin" as const }, csrf: "token-1" }
const KEY = {
  name: "xfr.example.com",
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: 1_796_032_800,
  used_by: [],
}
const ADDED = {
  name: "xfr.example.com",
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: 1_796_032_800,
  durable: true,
  secret_base64: "c2VjcmV0IG9mIHRoZSBzZXJ2ZXIsIDMyIGJ5dGVzIGxvbmc=",
}
const GIVEN = { ...ADDED, made: false, secret_octets: 20, secret_base64: undefined }
const PEER = "c2VjcmV0IG9mIHRoZSBwZWVy"

afterEach(() => {
  session.clear()
})

test("readTsigKeys sends GET /api/tsig-keys and gives the list", async () => {
  const { calls, send } = stubFetch(() => json({ keys: [KEY], fault: null }))
  const result = await readTsigKeys(undefined, send)
  assert.equal(calls[0]?.url, "/api/tsig-keys")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: { keys: [KEY], fault: null }, etag: undefined })
})

test("readTsigKeys passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readTsigKeys(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readTsigKeys gives a fault with no keys", async () => {
  const { send } = stubFetch(() => json({ keys: [], fault: "wrong_mode" }))
  const result = await readTsigKeys(undefined, send)
  assert.ok(result.ok)
  assert.equal(result.data.fault, "wrong_mode")
})

test("readTsigKeys gives a bad body for a list that is not one", async () => {
  for (const body of [{}, { keys: [KEY] }, { keys: "x", fault: null }, { keys: [{ name: 7 }], fault: null }]) {
    const { send } = stubFetch(() => json(body))
    const result = await readTsigKeys(undefined, send)
    assert.ok(!result.ok, JSON.stringify(body))
    assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  }
})

test("addTsigKey sends POST with the forgery token, and a made secret sends no secret member", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json(ADDED, 201))
  const result = await addTsigKey({ name: "xfr.example.com", algorithm: "hmac-sha256" }, send)
  assert.equal(calls[0]?.url, "/api/tsig-keys")
  assert.equal(calls[0]?.init.method, "POST")
  const headers = headersOf(calls[0])
  assert.equal(headers.get("x-csrf-token"), "token-1")
  assert.equal(headers.get("content-type"), "application/json")
  assert.equal(headers.get("idempotency-key"), null)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { name: "xfr.example.com", algorithm: "hmac-sha256" })
  assert.deepEqual(result, { ok: true, data: ADDED, etag: undefined })
})

test("addTsigKey sends a given secret in the body alone", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json(GIVEN, 201))
  const result = await addTsigKey({ name: "old.example.net", algorithm: "hmac-sha1", secret_base64: PEER }, send)
  assert.ok(result.ok)
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), {
    name: "old.example.net",
    algorithm: "hmac-sha1",
    secret_base64: PEER,
  })
  assert.ok(!calls[0]?.url.includes(PEER), "the secret is in the address")
  for (const [name, header] of headersOf(calls[0])) assert.ok(!header.includes(PEER), `the secret is in ${name}`)
})

test("addTsigKey gives a bad body for a 201 of each wrong shape", async () => {
  session.set(ADMIN)
  const made: NewTsigKey = { name: "xfr.example.com" }
  const given: NewTsigKey = { name: "xfr.example.com", secret_text: "a secret of the peer" }
  const cases: [NewTsigKey, unknown][] = [
    [made, { ...ADDED, name: undefined }],
    [made, { ...ADDED, algorithm: 256 }],
    [made, { ...ADDED, secret_octets: "32" }],
    [made, { ...ADDED, created_at: null }],
    [made, { ...ADDED, made: "yes" }],
    [made, { ...ADDED, durable: undefined }],
    [made, { ...ADDED, secret_base64: 7 }],
    // No secret where the server made it.
    [made, { ...ADDED, secret_base64: undefined }],
    // A secret where the body sent one.
    [given, ADDED],
    [{ name: "xfr.example.com", secret_base64: PEER }, ADDED],
    [made, null],
    [made, "added"],
  ]
  for (const [body, answer] of cases) {
    const { send } = stubFetch(() => json(answer, 201))
    const result = await addTsigKey(body, send)
    assert.ok(!result.ok, JSON.stringify(answer))
    assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE, JSON.stringify(answer))
    assert.ok(!JSON.stringify(result.problem).includes(ADDED.secret_base64), "the problem holds the secret")
  }
})

test("addTsigKey gives the problem of a refusal with its setting", async () => {
  session.set(ADMIN)
  const refused = { type: "/problems/tsig-key-exists", title: "A key of this name is in place", setting: "name" }
  const { send } = stubFetch(() => problem(409, refused))
  const result = await addTsigKey({ name: "xfr.example.com" }, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/tsig-key-exists")
  assert.equal(result.problem.setting, "name")
})

test("removeTsigKey sends DELETE with the forgery token and no body", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json({ name: "xfr.example.com", removed: true }))
  const result = await removeTsigKey("xfr.example.com", send)
  assert.equal(calls[0]?.url, "/api/tsig-keys/xfr.example.com")
  assert.equal(calls[0]?.init.method, "DELETE")
  assert.equal(headersOf(calls[0]).get("x-csrf-token"), "token-1")
  assert.equal(calls[0]?.init.body ?? null, null)
  assert.deepEqual(result, { ok: true, data: { name: "xfr.example.com", removed: true }, etag: undefined })
})

test("removeTsigKey percent-encodes a name with a backslash in the path", async () => {
  session.set(ADMIN)
  const { calls, send } = stubFetch(() => json({ name: "a\\032b.example", removed: true }))
  await removeTsigKey("a\\032b.example", send)
  assert.equal(calls[0]?.url, "/api/tsig-keys/a%5C032b.example")
})

test("a 409 tsig-key-in-use reads into the problem with used_by", async () => {
  session.set(ADMIN)
  const used_by = [{ zone: "home-arpa", setting: "transfer.allow[0].key" }, { setting: "zones.transfer.allow[0].key" }]
  const inUse = {
    type: "/problems/tsig-key-in-use",
    title: "The revision in force names this key",
    detail: "no",
    used_by,
  }
  const { send } = stubFetch(() => problem(409, inUse))
  const result = await removeTsigKey("xfr.example.com", send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, "/problems/tsig-key-in-use")
  assert.deepEqual(result.problem.used_by, used_by)
})

test("the algorithms are the names of the schema, in its order", () => {
  const schema = readFixture().components?.schemas?.TsigAlgorithmName as { enum?: unknown } | undefined
  assert.deepEqual([...TSIG_ALGORITHMS], schema?.enum)
})

// Two types are the same where no type tells them apart, an optional field too.
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
const SAME_USE: Same<KeyUse, TsigKeyUse> = true

test("the use of a key in a problem is the generated TsigKeyUse", () => {
  assert.equal(SAME_USE, true)
})
