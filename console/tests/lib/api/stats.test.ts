import assert from "node:assert/strict"
import { test } from "node:test"

import { BAD_BODY_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import { readHourly, readLatency, readTop, readTopBlocked, readUpstreams } from "../../../lib/api/stats.ts"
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
  behind: false,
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

const LATENCY = {
  answers: 51234,
  queries: 51300,
  since: FROM,
  counting: true,
  behind: false,
  p50: { from_us: 0, to_us: 100 },
  p95: { from_us: 31600, to_us: 42200 },
  p99: { from_us: 10000000 },
}

test("readLatency sends GET /api/stats/latency with from and to, and gives the bands", async () => {
  const { calls, send } = stubFetch(() => json(LATENCY))
  const result = await readLatency({ from: FROM, to: TO }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/latency?from=${FROM}&to=${TO}`)
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: LATENCY, etag: undefined })
})

test("readLatency passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readLatency({ from: FROM, to: TO }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readLatency gives the problem of a 503", async () => {
  const { send } = stubFetch(unavailable)
  const result = await readLatency({ from: FROM, to: TO }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})

test("readTop sends names as domains, with from, to and limit, and gives the ranks, names_since and names_missing", async () => {
  const answer = {
    names_since: FROM,
    names_missing: true,
    ranks: [
      { key: "example.com.", queries: 412, blocked: 0 },
      { key: "other", queries: 30, blocked: 4 },
    ],
  }
  const { calls, send } = stubFetch(() => json(answer))
  const result = await readTop({ list: "names", from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/top?kind=domains&from=${FROM}&to=${TO}&limit=10`)
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
})

// The server leaves names_since out where no hour of the range names a key.
test("readTop gives an answer without names_since as the server sends it", async () => {
  const answer = { names_missing: false, ranks: [{ key: "other", queries: 30, blocked: 4 }] }
  const { send } = stubFetch(() => json(answer))
  const result = await readTop({ list: "names", from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
})

// A server of contract 2 answers the list alone.
test("readTop gives a problem of the console for a body without ranks", async () => {
  const { send } = stubFetch(() => json([{ key: "example.com.", queries: 412, blocked: 0 }]))
  const result = await readTop({ list: "names", from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  assert.equal(result.problem.status, 0)
  assert.equal(result.problem.detail, "the answer holds no ranks")
})

test("readTop sends devices as clients, and the limit it gets", async () => {
  const { calls, send } = stubFetch(() => json({ ranks: [] }))
  await readTop({ list: "devices", from: FROM, to: TO, limit: 25 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/top?kind=clients&from=${FROM}&to=${TO}&limit=25`)
})

test("readTop leaves out a limit that it does not get", async () => {
  const { calls, send } = stubFetch(() => json({ ranks: [] }))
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

test("readTopBlocked sends GET /api/stats/top-blocked with from, to and limit, and gives the whole answer", async () => {
  const answer = {
    exact: false,
    names_since: FROM,
    names: [
      { key: "ads.example.", blocked: 412 },
      { key: "other", blocked: 18 },
    ],
  }
  const { calls, send } = stubFetch(() => json(answer))
  const result = await readTopBlocked({ from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.equal(calls[0]?.url, `/api/stats/top-blocked?from=${FROM}&to=${TO}&limit=10`)
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
})

// The server leaves names_since out where no hour of the range names a blocked name.
test("readTopBlocked gives an answer without names_since as the server sends it", async () => {
  const answer = { exact: true, names: [] }
  const { send } = stubFetch(() => json(answer))
  const result = await readTopBlocked({ from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.deepEqual(result, { ok: true, data: answer, etag: undefined })
})

test("readTopBlocked gives a problem of the console for a body without names", async () => {
  const { send } = stubFetch(() => json([{ key: "ads.example.", blocked: 412 }]))
  const result = await readTopBlocked({ from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.type, BAD_BODY_PROBLEM_TYPE)
  assert.equal(result.problem.detail, "the answer holds no names")
})

test("readTopBlocked passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readTopBlocked({ from: FROM, to: TO, limit: 10 }, controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})

test("readTopBlocked gives the problem of a 503", async () => {
  const { send } = stubFetch(unavailable)
  const result = await readTopBlocked({ from: FROM, to: TO, limit: 10 }, undefined, send)
  assert.ok(!result.ok)
  assert.equal(result.problem.status, 503)
})

const UPSTREAMS = {
  window_seconds: 3600,
  upstreams: [],
  walk: { since: FROM, asked: 0, answered: 0, failed: 0, dropped: 0 },
}

test("readUpstreams sends GET /api/stats/upstreams with no range, and gives the whole answer", async () => {
  const { calls, send } = stubFetch(() => json(UPSTREAMS))
  const result = await readUpstreams(undefined, send)
  assert.equal(calls[0]?.url, "/api/stats/upstreams")
  assert.equal(calls[0]?.init.method, "GET")
  assert.deepEqual(result, { ok: true, data: UPSTREAMS, etag: undefined })
})

test("readUpstreams passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readUpstreams(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})
