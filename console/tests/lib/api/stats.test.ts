import assert from "node:assert/strict"
import { test } from "node:test"

import { readHourly, readTop } from "../../../lib/api/stats.ts"
import { followsSignal, heldFetch, json, stubFetch } from "../../helpers.ts"

const FROM = 1789134000000
const TO = 1789137600000

const HOUR = {
  hour: FROM,
  queries: 12,
  blocked: 2,
  cached: 5,
  failed: 0,
  counting: false,
  p50_us: 800,
  p95_us: 14200,
  p99_us: 30000,
}

function unavailable(): Response {
  return new Response(
    JSON.stringify({ type: "/problems/503", title: "No query log", status: 503, detail: "the query log does not run" }),
    { status: 503, headers: { "content-type": "application/problem+json" } },
  )
}

test("readHourly sends GET /api/stats/hourly with from and to, and gives the hours", async () => {
  const { calls, send } = stubFetch(() => json([HOUR]))
  const result = await readHourly({ from: FROM, to: TO }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/hourly?from=${FROM}&to=${TO}`)
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: [HOUR], etag: undefined })
})

test("readHourly passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readHourly({ from: FROM, to: TO }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readHourly gives the problem of a 503", async () => {
  const { send } = stubFetch(unavailable)
  const result = await readHourly({ from: FROM, to: TO }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
  assert.equal(result.problem.detail, "the query log does not run")
})

test("readTop sends names as domains, with from, to and limit, and gives the rows", async () => {
  const rows = [
    { key: "example.com.", queries: 412, blocked: 0 },
    { key: "other", queries: 30, blocked: 4 },
  ]
  const { calls, send } = stubFetch(() => json(rows))
  const result = await readTop({ list: "names", from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/top?kind=domains&from=${FROM}&to=${TO}&limit=10`)
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: rows, etag: undefined })
})

test("readTop sends devices as clients, and the limit it gets", async () => {
  const { calls, send } = stubFetch(() => json([]))
  await readTop({ list: "devices", from: FROM, to: TO, limit: 25 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/top?kind=clients&from=${FROM}&to=${TO}&limit=25`)
})

test("readTop leaves out a limit that it does not get", async () => {
  const { calls, send } = stubFetch(() => json([]))
  await readTop({ list: "names", from: FROM, to: TO }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/top?kind=domains&from=${FROM}&to=${TO}`)
})

test("readTop passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readTop({ list: "names", from: FROM, to: TO, limit: 10 }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readTop gives the problem of a 503", async () => {
  const { send } = stubFetch(unavailable)
  const result = await readTop({ list: "devices", from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
  assert.equal(result.problem.title, "No query log")
})
