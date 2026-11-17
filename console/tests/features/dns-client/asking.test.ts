import assert from "node:assert/strict"
import { test } from "node:test"

import { askWithRetry, isClientBusy, withNote } from "../../../features/dns-client/asking.ts"
import type { Result } from "../../../lib/api/client.ts"
import type { DnsClientReply } from "../../../lib/api/dns-client.ts"
import type { Problem } from "../../../lib/api/problem.ts"

const QUERY = { server: "192.0.2.53", name: "example.com" }

const REPLY: DnsClientReply = {
  server: { address: "192.0.2.53", port: 53, resolved: [] },
  outcome: "answered",
  attempts: [],
}

const refused = (type: string, status = 429): Result<DnsClientReply> => ({
  ok: false,
  problem: { type, title: "No", status } satisfies Problem,
})
const BUSY = refused("/problems/dns-client-busy")
const RATE = refused("/problems/dns-client-rate")
const GUARD = refused("/problems/too-many-attempts")
const ANSWERED: Result<DnsClientReply> = { ok: true, data: REPLY, etag: undefined }

// An ask that gives its answers in turn, and a wait that keeps each time.
function stubs(...answers: Result<DnsClientReply>[]) {
  const waits: number[] = []
  let asks = 0
  return {
    waits,
    asks: () => asks,
    ask: async () => {
      asks += 1
      return answers.shift() ?? ANSWERED
    },
    wait: async (ms: number) => {
      waits.push(ms)
    },
  }
}

test("isClientBusy is true for dns-client-busy alone", () => {
  assert.equal(!BUSY.ok && isClientBusy(BUSY.problem), true)
  assert.equal(!RATE.ok && isClientBusy(RATE.problem), false)
  assert.equal(!GUARD.ok && isClientBusy(GUARD.problem), false)
  const other = refused("/problems/dns-client-busy", 503)
  assert.equal(!other.ok && isClientBusy(other.problem), false)
})

test("an answer comes back with no wait", async () => {
  const stub = stubs(ANSWERED)
  assert.deepEqual(await askWithRetry(QUERY, stub), ANSWERED)
  assert.deepEqual([stub.asks(), stub.waits], [1, []])
})

test("the first dns-client-busy asks once more after one second", async () => {
  const stub = stubs(BUSY, ANSWERED)
  assert.deepEqual(await askWithRetry(QUERY, stub), ANSWERED)
  assert.deepEqual([stub.asks(), stub.waits], [2, [1000]])
})

test("a second dns-client-busy gives the problem", async () => {
  const stub = stubs(BUSY, BUSY, ANSWERED)
  assert.deepEqual(await askWithRetry(QUERY, stub), BUSY)
  assert.equal(stub.asks(), 2)
})

test("dns-client-rate and a 429 of the guard give the problem with no second ask", async () => {
  for (const answer of [RATE, GUARD]) {
    const stub = stubs(answer)
    assert.deepEqual(await askWithRetry(QUERY, stub), answer)
    assert.deepEqual([stub.asks(), stub.waits], [1, []])
  }
})

test("an abort in the wait asks nothing more and gives the first answer", async () => {
  const controller = new AbortController()
  let asks = 0
  const started = Date.now()
  const pending = askWithRetry(QUERY, {
    ask: async () => {
      asks += 1
      return BUSY
    },
    signal: controller.signal,
  })
  await Promise.resolve()
  await Promise.resolve()
  controller.abort()
  assert.deepEqual(await pending, BUSY)
  assert.equal(asks, 1)
  assert.ok(Date.now() - started < 900, "the wait did not end with the abort")
})

test("a signal that aborted before the call asks once and does not wait", async () => {
  const controller = new AbortController()
  controller.abort()
  let asks = 0
  const started = Date.now()
  const result = await askWithRetry(QUERY, {
    ask: async () => {
      asks += 1
      return BUSY
    },
    signal: controller.signal,
  })
  assert.deepEqual(result, BUSY)
  assert.equal(asks, 1)
  assert.ok(Date.now() - started < 900, "the wait did not end at once")
})

test("withNote ends the words of the server with a period before the note", () => {
  assert.equal(withNote("Ask again in 42 seconds", "The limit counts."), "Ask again in 42 seconds. The limit counts.")
  assert.equal(withNote("Ask again later.", "The limit counts."), "Ask again later. The limit counts.")
  assert.equal(withNote(undefined, "The limit counts."), "The limit counts.")
  assert.equal(withNote("  ", "The limit counts."), "The limit counts.")
})
