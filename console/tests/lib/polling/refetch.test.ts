// 07-server-state.md, "Polling" (ADR-046.11). The read step of a poll reads the queries that a page
// watches again, and waits for them.
import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { refetchActive } from "../../../lib/polling/refetch.ts"

test("a poll reads the watched queries of its keys, waits for them, and skips a query that no page watches", async () => {
  const client = makeQueryClient()
  const reads: string[] = []
  let finish = () => {}
  const observer = new QueryObserver(client, {
    queryKey: ["health"],
    queryFn: () => {
      reads.push("health")
      return reads.length === 1 ? 1 : new Promise<number>((resolve) => (finish = () => resolve(2)))
    },
  })
  const stop = observer.subscribe(() => undefined)
  await new Promise((resolve) => setTimeout(resolve, 1))
  // A query that a page watched before, and that the cache still holds.
  client.getQueryCache().build(client, { queryKey: ["info"], queryFn: () => reads.push("info"), gcTime: Infinity })

  let done = false
  const poll = refetchActive(client, [["health"], ["info"]])(new AbortController().signal).then(() => (done = true))
  await new Promise((resolve) => setTimeout(resolve, 1))
  assert.deepEqual(reads, ["health", "health"])
  assert.equal(done, false, "the poll waits for its read")

  finish()
  await poll
  assert.equal(client.getQueryData(["health"]), 2)
  assert.deepEqual(reads, ["health", "health"], "no page watches info, so the poll does not read it")
  stop()
})

test("a poll joins a read in flight and does not stop it", async () => {
  const client = makeQueryClient()
  let reads = 0
  let finish = () => {}
  const observer = new QueryObserver(client, {
    queryKey: ["health"],
    queryFn: () => {
      reads += 1
      return reads === 1 ? 1 : new Promise<number>((resolve) => (finish = () => resolve(2)))
    },
  })
  const stop = observer.subscribe(() => undefined)
  await new Promise((resolve) => setTimeout(resolve, 1))
  // "Read again" of the page, held open.
  const again = observer.refetch()

  let done = false
  const poll = refetchActive(client, [["health"]])(new AbortController().signal).then(() => (done = true))
  await new Promise((resolve) => setTimeout(resolve, 1))
  assert.equal(reads, 2, "the poll starts no read of its own")
  assert.equal(done, false, "the poll waits for the read in flight")

  finish()
  await poll
  await again
  assert.equal(reads, 2)
  assert.equal(client.getQueryData(["health"]), 2)
  stop()
})
