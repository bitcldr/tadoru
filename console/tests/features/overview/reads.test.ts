import assert from "node:assert/strict"
import { test } from "node:test"

import {
  hourlyQuery,
  latencyQuery,
  topBlockedQuery,
  topQuery,
  upstreamsQuery,
} from "../../../features/overview/reads.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { rangeOf } from "../../../lib/polling/overview-range.ts"
import { json, stubFetch } from "../../helpers.ts"

const HOUR = {
  hour: 0,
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

// The key names the range, so each poll reads the same query and the panel keeps its data. The
// ends of the range come from the clock when the read starts.
test("the hours of a range read its ends at the time of the read, under a key of the range", async () => {
  const { calls, send } = stubFetch(() => json([HOUR]))
  const query = hourlyQuery("7d", send)
  assert.deepEqual(query.queryKey, ["stats", "hourly", "7d"])
  const before = Date.now()
  const read = await makeQueryClient().query(query)
  const after = Date.now()
  const sent = new URL(calls[0]?.url ?? "", "http://console.invalid").searchParams
  const to = Number(sent.get("to"))
  assert.ok(to >= before && to <= after)
  assert.equal(Number(sent.get("from")), rangeOf("7d", to).from)
  assert.deepEqual(read, { from: rangeOf("7d", to).from, to, hours: [HOUR] })
})

test("a top list reads ten rows of its range, under a key of the list and the range, with its ends", async () => {
  const answer = { names_since: 0, names_missing: false, ranks: [{ key: "192.0.2.4", queries: 4, blocked: 0 }] }
  const { calls, send } = stubFetch(() => json(answer))
  const query = topQuery("devices", "30d", send)
  assert.deepEqual(query.queryKey, ["stats", "top", "devices", "30d"])
  const read = await makeQueryClient().query(query)
  const sent = new URL(calls[0]?.url ?? "", "http://console.invalid").searchParams
  const to = Number(sent.get("to"))
  assert.equal(Number(sent.get("from")), rangeOf("30d", to).from)
  assert.deepEqual(read, { from: rangeOf("30d", to).from, to, ...answer })
  assert.equal(sent.get("kind"), "clients")
  assert.equal(sent.get("limit"), "10")
})

test("the top blocked names read ten rows of the range, under a key of the range, with its ends", async () => {
  const answer = { exact: true, names_since: 0, names: [{ key: "ads.example.", blocked: 4 }] }
  const { calls, send } = stubFetch(() => json(answer))
  const query = topBlockedQuery("7d", send)
  assert.deepEqual(query.queryKey, ["stats", "top-blocked", "7d"])
  const read = await makeQueryClient().query(query)
  const sent = new URL(calls[0]?.url ?? "", "http://console.invalid")
  const to = Number(sent.searchParams.get("to"))
  assert.equal(sent.pathname, "/api/stats/top-blocked")
  assert.equal(Number(sent.searchParams.get("from")), rangeOf("7d", to).from)
  assert.equal(sent.searchParams.get("limit"), "10")
  assert.deepEqual(read, { from: rangeOf("7d", to).from, to, ...answer })
})

// The times of the whole range, as the server gives them, with the ends of the range,
// so the card can tell whether `since` is later than the first hour.
test("the response times read the ends of the range at the time of the read, under a key of the range, with its ends", async () => {
  const answer = { answers: 4, queries: 4, counting: true, behind: false, since: 0, p50: { from_us: 0, to_us: 100 } }
  const { calls, send } = stubFetch(() => json(answer))
  const query = latencyQuery("30d", send)
  assert.deepEqual(query.queryKey, ["stats", "latency", "30d"])
  const read = await makeQueryClient().query(query)
  const sent = new URL(calls[0]?.url ?? "", "http://console.invalid")
  const to = Number(sent.searchParams.get("to"))
  assert.equal(sent.pathname, "/api/stats/latency")
  assert.equal(Number(sent.searchParams.get("from")), rangeOf("30d", to).from)
  assert.deepEqual(read, { from: rangeOf("30d", to).from, to, ...answer })
})

test("a failed read of the hours throws its problem", async () => {
  const { send } = stubFetch(() => json({ type: "about:blank", title: "No log", status: 503 }, 503))
  await assert.rejects(makeQueryClient().query(hourlyQuery("24h", send)), (error: { status: number }) => {
    return error.status === 503
  })
})

const BUSY = { type: "/problems/busy", title: "Another request of this kind is running", status: 429 }

// The server lets one read of the upstreams run at a time, so a second open page can get a 429.
test("a busy answer for the upstreams gets one more read after a second, under a key with no range", async () => {
  const answer = { window_seconds: 3600, upstreams: [] }
  let tries = 0
  const { calls, send } = stubFetch(() => (++tries === 1 ? json(BUSY, 429) : json(answer)))
  const query = upstreamsQuery(send)
  assert.deepEqual(query.queryKey, ["stats", "upstreams"])
  assert.equal(query.retryDelay(0, { ...BUSY }), 1000)
  const read = await makeQueryClient().query({ ...query, retryDelay: 0 })
  assert.deepEqual(read, answer)
  assert.equal(calls.length, 2)
})

for (const [name, status, reads] of [
  ["a second busy answer", 429, 2],
  ["a server that does not answer the route", 503, 1],
] as const) {
  test(`the upstreams throw the problem of ${name}, after ${reads} reads`, async () => {
    const { calls, send } = stubFetch(() => json({ ...BUSY, status }, status))
    await assert.rejects(
      makeQueryClient().query({ ...upstreamsQuery(send), retryDelay: 0 }),
      (error: { status: number }) => error.status === status,
    )
    assert.equal(calls.length, reads)
  })
}
