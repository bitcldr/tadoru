// The changes of the Shared keys page on the cache of queries: one more send after the first 429
// busy, the reads after each step, the secret out of the mutation, and the read of the view of a
// lost answer as a Result. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"
import { test } from "node:test"

import { MutationObserver } from "@tanstack/query-core"

import {
  addRun,
  readForLost,
  removeRun,
  takeTsigSecret,
  tsigKeyAdd,
  tsigKeyRemove,
} from "../../../features/shared-keys/reads.ts"
import type { Result } from "../../../lib/api/client.ts"
import { keys } from "../../../lib/api/keys.ts"
import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import type { AddedTsigKey } from "../../../lib/api/tsig-keys.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

const ADDED: AddedTsigKey = {
  name: "xfr.example.com",
  algorithm: "hmac-sha256",
  secret_octets: 32,
  made: true,
  created_at: 1_796_032_800,
  durable: true,
  secret_base64: "q3Rk1yE0V2hMc2VjcmV0IG9mIHRoZSB0ZXN0IGtleSE=",
}
const BUSY: Problem = { type: "/problems/busy", title: "A change runs", status: 429 }
const busy = (): Result<never> => ({ ok: false, problem: BUSY })
const CONTEXT = { earlier: false, lost: false }

// A wait that keeps its times and does not wait.
function waits() {
  const times: number[] = []
  return { times, wait: async (ms: number) => void times.push(ms) }
}

// Gives each answer in turn, and the last one again.
function answers<T>(...results: Result<T>[]) {
  let at = 0
  const sends = () => at
  const send = async () => results[Math.min(at++, results.length - 1)] as Result<T>
  return { send, sends }
}

test("the add waits one second after the first 429 busy, and sends once more", async () => {
  const { times, wait } = waits()
  const once = answers<AddedTsigKey>(busy(), { ok: true, data: ADDED, etag: undefined })
  assert.equal((await addRun(once.send, CONTEXT, wait)).kind, "secret")
  assert.equal(once.sends(), 2)
  const twice = answers<AddedTsigKey>(busy())
  assert.equal((await addRun(twice.send, CONTEXT, wait)).kind, "top")
  assert.equal(twice.sends(), 2)
  assert.deepEqual(times, [1000, 1000])
})

test("a second 429 of Try again of the view of a lost answer says that a change runs", async () => {
  const { wait } = waits()
  const twice = answers<AddedTsigKey>(busy())
  assert.equal((await addRun(twice.send, { earlier: false, lost: true }, wait)).kind, "runs")
})

test("the remove waits one second after the first 429 busy, and sends once more", async () => {
  const { times, wait } = waits()
  const once = answers<unknown>(busy(), { ok: true, data: {}, etag: undefined })
  assert.equal((await removeRun(once.send, wait)).kind, "removed")
  const twice = answers<unknown>(busy())
  assert.equal((await removeRun(twice.send, wait)).kind, "busy")
  assert.equal(twice.sends(), 2)
  assert.deepEqual(times, [1000, 1000])
})

// The page holds the list and the health, and each change reads them again where its step says.
async function pageOf(answer: () => Response) {
  const { send, calls } = stubFetch(answer)
  const client = makeQueryClient()
  for (const key of [keys.tsigKeys, keys.health]) {
    client.setQueryData(key, { held: true })
  }
  const stale = () =>
    [keys.tsigKeys, keys.health].filter((key) => client.getQueryState(key)?.isInvalidated === true).length
  return { client, send, calls, stale }
}

test("an add that landed, or whose answer is lost, reads the list and the health again", async () => {
  for (const [label, answer] of [
    ["a 201", () => json({ ...ADDED, secret_base64: undefined }, 201)],
    ["a 502 of a proxy", () => new Response("Bad gateway", { status: 502 })],
  ] as const) {
    const { client, send, stale } = await pageOf(answer)
    const add = new MutationObserver(client, tsigKeyAdd(send))
    await add.mutate({ body: { name: "xfr.example.com", algorithm: "hmac-sha256" }, context: CONTEXT })
    assert.equal(stale(), 2, label)
  }
})

test("an add that the server refused for a field reads nothing again", async () => {
  const refusal = { type: "/problems/tsig-key-name", title: "Not a name", setting: "name" }
  const { client, send, stale } = await pageOf(() => problem(422, refusal))
  const add = new MutationObserver(client, tsigKeyAdd(send))
  const step = await add.mutate({ body: { name: "-", algorithm: "hmac-sha256" }, context: CONTEXT })
  assert.equal(step.kind, "field")
  assert.equal(stale(), 0)
})

test("a remove reads the list and the health again, but after a 400 and a 403", async () => {
  for (const [status, reads] of [
    [200, 2],
    [404, 2],
    [400, 0],
    [403, 0],
  ] as const) {
    const answer =
      status === 200
        ? () => json({ name: "xfr.example.com" })
        : () => problem(status, { type: "/problems/x", title: "No" })
    const { client, send, calls, stale } = await pageOf(answer)
    const remove = new MutationObserver(client, tsigKeyRemove(send))
    await remove.mutate("xfr.example.com")
    assert.equal(stale(), reads, String(status))
    assert.equal(calls[0]?.url, "/api/tsig-keys/xfr.example.com")
  }
})

test("the secret leaves the mutation, and the reset drops the answer of the observer", async () => {
  const { send } = stubFetch(() => json(ADDED, 201))
  const client = makeQueryClient()
  const add = new MutationObserver(client, tsigKeyAdd(send))
  const step = await add.mutate({ body: { name: "xfr.example.com", algorithm: "hmac-sha256" }, context: CONTEXT })
  assert.equal(step.kind, "secret")
  if (step.kind !== "secret") return
  assert.equal(
    takeTsigSecret(step, () => add.reset()),
    ADDED.secret_base64,
  )
  assert.equal(add.getCurrentResult().data, undefined)
  assert.equal(client.getMutationCache().getAll().length, 0)
})

test("the read of the view of a lost answer gives a Result, also for a throw", async () => {
  const read = await readForLost(async () => ({ keys: [], fault: null }))
  assert.equal(read.ok, true)
  const refused = await readForLost(async () => {
    throw { type: "/problems/unavailable", title: "Nothing answers", status: 503 } satisfies Problem
  })
  assert.equal(refused.ok ? "" : refused.problem.type, "/problems/unavailable")
  const stopped = await readForLost(async () => {
    throw new Error("stopped")
  })
  assert.equal(stopped.ok ? "" : stopped.problem.type, NETWORK_PROBLEM_TYPE)
})
