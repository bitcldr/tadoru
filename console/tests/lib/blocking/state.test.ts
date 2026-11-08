import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import { keys } from "../../../lib/api/keys.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { switchChange, switchQuery, takeRead } from "../../../lib/blocking/state.ts"
import type { Switch } from "../../../lib/blocking/switch.ts"
import * as session from "../../../lib/session/store.ts"
import { json } from "../../helpers.ts"

const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)
const PROBLEM: Problem = { type: "console/network", title: "No answer", status: 0 }
const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }

afterEach(() => {
  session.clear()
})

test("takeRead gives the Switch of a read that works", () => {
  const read = takeRead(
    { ok: true, data: { state: "off", enabled: true, in_force: "off", remaining_seconds: 60 }, etag: undefined },
    undefined,
    NOW,
  )
  assert.deepEqual(read, { kind: "off", until: NOW + 60_000 })
})

test("takeRead throws the problem of a failed read", () => {
  assert.throws(
    () => takeRead({ ok: false, problem: PROBLEM }, { kind: "on" }, NOW),
    (error) => error === PROBLEM,
  )
})

test("takeRead keeps the held Switch when a change landed while the read ran, and drops the read", () => {
  const held: Switch = { kind: "off", until: null }
  assert.equal(
    takeRead({ ok: true, data: { state: "on", enabled: true, in_force: "on" }, etag: undefined }, held, NOW, true),
    held,
  )
  assert.equal(takeRead({ ok: false, problem: PROBLEM }, held, NOW, true), held)
})

// A server whose answers wait until the test lets them go: one queue for the reads, one for the
// changes. Each call keeps its signal, so a test can see a stopped read.
function heldServer() {
  const reads: { answer: (response: Response) => void; signal: AbortSignal }[] = []
  const puts: ((response: Response) => void)[] = []
  const send = (input: RequestInfo | URL) => {
    const request = input as Request
    return new Promise<Response>((resolve) => {
      if (request.method === "PUT") puts.push(resolve)
      else reads.push({ answer: resolve, signal: request.signal })
    })
  }
  return { reads, puts, send: send as typeof fetch }
}

// Gives the cache, the interceptors and the timers of the test time to run.
const pause = () => new Promise((resolve) => setTimeout(resolve, 20))

function blocking() {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const server = heldServer()
  const query = new QueryObserver(client, switchQuery(server.send))
  const stop = query.subscribe(() => undefined)
  const change = new MutationObserver(client, switchChange(server.send))
  return { client, server, change, stop }
}

test("a change stops the read in flight first, and takes the answer of the PUT", async () => {
  const { client, server, change, stop } = blocking()
  await pause()
  assert.equal(server.reads.length, 1)

  const sent = change.mutate({ kind: "off-until-on" })
  await pause()
  assert.equal(server.reads[0]?.signal.aborted, true, "the change stopped the read")
  server.puts[0]?.(json({ state: "off" }))
  const result = await sent
  assert.equal(result.ok, true)

  server.reads[0]?.answer(json({ state: "on" }))
  await pause()
  assert.deepEqual(client.getQueryData(keys.blockingState), { kind: "off", until: null })
  stop()
})

// ADR-020.2. A read of the poll that starts while the PUT runs can carry the state before the
// change. The PUT answers first, and the late read changes nothing.
test("a read held over the PUT changes nothing after the PUT answers", async () => {
  const { client, server, change, stop } = blocking()
  await pause()
  server.reads[0]?.answer(json({ state: "on" }))
  await pause()
  assert.deepEqual(client.getQueryData(keys.blockingState), { kind: "on" })

  const sent = change.mutate({ kind: "off-until-on" })
  await pause()
  void client.refetchQueries({ queryKey: keys.blockingState })
  await pause()
  assert.equal(server.reads.length, 2, "the poll read while the PUT ran")
  server.puts[0]?.(json({ state: "off" }))
  await sent
  assert.deepEqual(client.getQueryData(keys.blockingState), { kind: "off", until: null })

  server.reads[1]?.answer(json({ state: "on" }))
  await pause()
  assert.deepEqual(client.getQueryData(keys.blockingState), { kind: "off", until: null })
  assert.equal(client.getQueryState(keys.blockingState)?.error, null)
  stop()
})

// The change stops the read in flight first. A failed change did not change the server, so it
// reads the switch again at once, and the stopped read does not wait for the next poll.
test("a failed change keeps the state, and reads the switch again in place of the stopped read", async () => {
  const { client, server, change, stop } = blocking()
  await pause()
  assert.equal(server.reads.length, 1)

  const sent = change.mutate({ kind: "off-until-on" })
  await pause()
  assert.equal(server.reads[0]?.signal.aborted, true, "the change stopped the read")
  server.puts[0]?.(json({ type: "/problems/forbidden", title: "No", status: 403 }, 403))
  const result = await sent
  assert.equal(result.ok, false)
  await pause()
  assert.equal(server.reads.length, 2, "the switch read again with no poll")

  server.reads[1]?.answer(json({ state: "off", remaining_seconds: 60 }))
  await pause()
  assert.equal((client.getQueryData(keys.blockingState) as Switch | undefined)?.kind, "off")
  stop()
})

test("a failed change keeps the state, and the read after it lands", async () => {
  const { client, server, change, stop } = blocking()
  await pause()
  server.reads[0]?.answer(json({ state: "on" }))
  await pause()

  const sent = change.mutate({ kind: "off-until-on" })
  await pause()
  void client.refetchQueries({ queryKey: keys.blockingState })
  await pause()
  server.puts[0]?.(json({ type: "/problems/forbidden", title: "No", status: 403 }, 403))
  await sent
  assert.deepEqual(client.getQueryData(keys.blockingState), { kind: "on" })
  await pause()

  for (const read of server.reads.slice(1)) read.answer(json({ state: "off", remaining_seconds: 60 }))
  await pause()
  assert.equal((client.getQueryData(keys.blockingState) as Switch | undefined)?.kind, "off")
  stop()
})

const UNAVAILABLE = { type: "/problems/busy", title: "Busy", status: 503 }

test("a failed read keeps the last Switch with its problem", async () => {
  const { client, server, stop } = blocking()
  await pause()
  server.reads[0]?.answer(json({ state: "on" }))
  await pause()

  void client.refetchQueries({ queryKey: keys.blockingState })
  await pause()
  server.reads[1]?.answer(json(UNAVAILABLE, 503))
  await pause()
  const state = client.getQueryState(keys.blockingState)
  assert.deepEqual(state?.data, { kind: "on" })
  assert.equal(state?.error?.status, 503)
  stop()
})

test("a failed first read gives no Switch and its problem", async () => {
  const { client, server, stop } = blocking()
  await pause()
  server.reads[0]?.answer(json(UNAVAILABLE, 503))
  await pause()
  const state = client.getQueryState(keys.blockingState)
  assert.equal(state?.data, undefined)
  assert.equal(state?.error?.status, 503)
  stop()
})

test("a change that answers after the end of its session changes no answer", async () => {
  const { client, server, change, stop } = blocking()
  await pause()
  server.reads[0]?.answer(json({ state: "on" }))
  await pause()

  const sent = change.mutate({ kind: "off-until-on" })
  await pause()
  session.clear()
  server.puts[0]?.(json({ state: "off" }))
  await sent
  assert.deepEqual(client.getQueryData(keys.blockingState), { kind: "on" })
  stop()
})
