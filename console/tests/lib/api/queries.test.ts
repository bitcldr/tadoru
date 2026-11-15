import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { clearColumn, readQueries } from "../../../lib/api/queries.ts"
import * as session from "../../../lib/session/store.ts"
import { followsSignal, heldFetch, json, stubFetch } from "../../helpers.ts"

const FROM = 1789134000000
const TO = 1789137600000

const ROW = {
  at: TO,
  client: "192.0.2.10",
  name: "example.com.",
  qtype: 1,
  rcode: 0,
  answers: 1,
  elapsed_us: 800,
  source: "cache",
  policy: "allowed",
  extended_errors: [],
  kind: "answered",
}

function problem(status: number, title: string, detail: string): Response {
  return new Response(JSON.stringify({ type: `/problems/${status}`, title, status, detail }), {
    status,
    headers: { "content-type": "application/problem+json" },
  })
}

test("readQueries sends GET /api/queries with device as client, and gives the rows", async () => {
  const answer = { rows: [ROW], dropped_in_range: 0 }
  const { calls, send } = stubFetch(() => json(answer))
  const result = await readQueries({ from: FROM, to: TO, device: "192.0.2.10", limit: 100 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/queries?from=${FROM}&to=${TO}&client=192.0.2.10&limit=100`)
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
})

test("readQueries encodes an IPv6 device", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries({ device: "2001:db8::1" }, undefined, send)
  assert.equal(calls[0]?.url, "/api/queries?client=2001%3Adb8%3A%3A1")
})

test("readQueries leaves out what the caller does not give, to included", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries({ from: FROM, limit: 50 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/queries?from=${FROM}&limit=50`)
})

test("readQueries with no parameter sends the bare path", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries({}, undefined, send)
  assert.equal(calls[0]?.url, "/api/queries")
})

test("readQueries passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readQueries({ from: FROM }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readQueries gives the problem of a 400", async () => {
  const { send } = stubFetch(() => problem(400, "Bad range", "from is after to"))
  const result = await readQueries({ from: TO, to: FROM }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 400)
  assert.equal(result.problem.detail, "from is after to")
})

test("readQueries gives the problem of a 503", async () => {
  const { send } = stubFetch(() => problem(503, "No query log", "the query log does not run"))
  const result = await readQueries({}, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
  assert.equal(result.problem.title, "No query log")
})

afterEach(() => {
  session.clear()
})

test("clearColumn sends POST /api/queries/redact with the column, purge and the forgery token", async () => {
  session.set({ identity: { id: "1", user: "ada", role: "operator" }, csrf: "token-1" })
  const cleared = { column: "client", rows: 4, still_carried: 0 }
  const { calls, send } = stubFetch(() => json(cleared))
  const result = await clearColumn("client", true, send)
  assert.equal(calls[0]?.url, "/api/queries/redact")
  assert.equal(calls[0]?.init.method, "POST")
  assert.equal(new Headers(calls[0]?.init.headers).get("x-csrf-token"), "token-1")
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), { column: "client", purge: true })
  assert.deepEqual(result, { ok: true, data: cleared, etag: undefined })
})

test("readQueries sends the sort, the order and a cursor", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries({ sort: "duration", order: "asc", before: "v2.x" }, undefined, send)
  await readQueries({ after: "v1.9" }, undefined, send)
  assert.equal(calls[0]?.url, "/api/queries?sort=duration&order=asc&before=v2.x")
  assert.equal(calls[1]?.url, "/api/queries?after=v1.9")
})

// The server takes a list as one value, with commas between the parts.
test("readQueries sends the part of the name, the types, the sources and the failure", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries({ nameContains: "ads", types: ["AAAA"], sources: ["local", "synthesized"] }, undefined, send)
  await readQueries({ failure: false, sources: ["cache"] }, undefined, send)
  await readQueries({ failure: true }, undefined, send)
  assert.equal(calls[0]?.url, "/api/queries?name_contains=ads&qtype=AAAA&source=local,synthesized")
  assert.equal(calls[1]?.url, "/api/queries?failure=false&source=cache")
  assert.equal(calls[2]?.url, "/api/queries?failure=true")
})

// In a URL, + is a space, and the server refuses a space. So the text goes
// with its signs escaped.
test("readQueries escapes the signs of the part of the name", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries({ nameContains: "a+b&c=d%_" }, undefined, send)
  assert.equal(calls[0]?.url, "/api/queries?name_contains=a%2Bb%26c%3Dd%25_")
})

test("readQueries sends the codes, the policies and the group", async () => {
  const { calls, send } = stubFetch(() => json({ rows: [], dropped_in_range: 0 }))
  await readQueries(
    { codes: ["NXDOMAIN", "SERVFAIL"], policies: ["group-off"], group: "kids", limit: 50 },
    undefined,
    send,
  )
  assert.equal(calls[0]?.url, "/api/queries?rcode=NXDOMAIN,SERVFAIL&policy=group-off&group=kids&limit=50")
})
