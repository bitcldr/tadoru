// 07-server-state.md, "Query keys": the reads of the Accounts page and of Your account.
import assert from "node:assert/strict"
import { test } from "node:test"

import { InfiniteQueryObserver } from "@tanstack/query-core"

import { accountHistoryQuery, accountsQuery, tokensQuery } from "../../../features/accounts/reads.ts"
import type { AccountChangeRow } from "../../../lib/api/accounts.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

const change = (seq?: number) =>
  ({ ...(seq === undefined ? {} : { seq }), at: 0, actor: "a", action: "password", account: "b" }) as AccountChangeRow

// A server that answers each call with the next answer of its list, and keeps each call.
function server(...answers: (() => Response)[]) {
  const { calls, send } = stubFetch(() => (answers.shift() ?? (() => json([])))())
  return { lines: () => calls.map((call) => `${call.init.method} ${call.url}`), send }
}

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

test("the accounts and the tokens read under their keys", async () => {
  const { lines, send } = server(
    () => json([{ id: "1", name: "ada" }]),
    () => json([{ id: "t1" }]),
  )
  const client = makeQueryClient()
  assert.deepEqual(accountsQuery(send).queryKey, ["accounts", "list"])
  assert.deepEqual(tokensQuery(send).queryKey, ["tokens"])
  assert.deepEqual(await client.query(accountsQuery(send)), [{ id: "1", name: "ada" }])
  assert.deepEqual(await client.query(tokensQuery(send)), [{ id: "t1" }])
  assert.deepEqual(lines(), ["GET /api/accounts", "GET /api/tokens"])
})

test("a failed read of the tokens throws its problem", async () => {
  const { send } = server(() => problem(403, { type: "/problems/forbidden", title: "No" }))
  await assert.rejects(makeQueryClient().query(tokensQuery(send)), (error: { status: number }) => error.status === 403)
})

test("the history reads the newest page, then the page below the smallest seq, until the end", async () => {
  const { lines, send } = server(
    () => json([change(3), change(2)]),
    () => json([change(1)]),
    () => json([]),
  )
  const history = new InfiniteQueryObserver(makeQueryClient(), accountHistoryQuery(send))
  const stop = history.subscribe(() => undefined)
  await pause()
  assert.deepEqual(accountHistoryQuery(send).queryKey, ["accounts", "history"])
  await history.fetchNextPage()
  await history.fetchNextPage()
  assert.equal(history.getCurrentResult().hasNextPage, false)
  assert.deepEqual(lines(), [
    "GET /api/accounts/history?limit=200",
    "GET /api/accounts/history?before=2&limit=200",
    "GET /api/accounts/history?before=1&limit=200",
  ])
  stop()
})

test("the history of a server with no seq offers no older page", async () => {
  const { send } = server(() => json([change(), change()]))
  const history = new InfiniteQueryObserver(makeQueryClient(), accountHistoryQuery(send))
  const stop = history.subscribe(() => undefined)
  await pause()
  assert.equal(history.getCurrentResult().hasNextPage, false)
  stop()
})
