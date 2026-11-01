// 07-server-state.md, "What each rule of today becomes": the pages of the History page are an
// infinite query, and the rollback is a mutation that resets them.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { InfiniteQueryObserver, MutationObserver, QueryObserver } from "@tanstack/query-core"

import { revisionsQuery, rollBackChange } from "../../../features/history/reads.ts"
import { keys, restartPages } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import type { Revision } from "../../../lib/api/revisions.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, problem, serverTag, stubFetch } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }

afterEach(() => {
  session.clear()
})

const row = (revision: number, running = false) =>
  ({ revision, command: `c-${revision}`, origin: "api", state: "activated", at: 0, running }) as unknown as Revision

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

// A server that answers each call with the next answer of its list, and keeps each call.
function server(...answers: (() => Response)[]) {
  const { calls, send } = stubFetch(() => (answers.shift() ?? (() => json([row(9, true)])))())
  const lines = () => calls.map((call) => `${call.init.method} ${call.url}`)
  return { calls, lines, send }
}

// The History page: the pages of the list, watched, and the health that a rollback marks stale.
async function page(send: typeof fetch) {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const list = new InfiniteQueryObserver(client, revisionsQuery(send))
  const stop = list.subscribe(() => undefined)
  await pause()
  return { client, list, stop }
}

test("the list reads the newest page, then the page below the smallest revision, until the end", async () => {
  const { lines, send } = server(
    () => json([row(3, true), row(2)]),
    () => json([row(1)]),
    () => json([]),
  )
  const { list, stop } = await page(send)
  assert.equal(list.getCurrentResult().hasNextPage, true)
  await list.fetchNextPage()
  await list.fetchNextPage()
  assert.equal(list.getCurrentResult().hasNextPage, false)
  assert.deepEqual(lines(), [
    "GET /api/revisions?limit=200",
    "GET /api/revisions?before=2&limit=200",
    "GET /api/revisions?before=1&limit=200",
  ])
  stop()
})

test("a list of a server that marks no running row offers no older page", async () => {
  const { send } = server(() => json([{ revision: 3 }, { revision: 2 }]))
  const { list, stop } = await page(send)
  assert.equal(list.getCurrentResult().hasNextPage, false)
  stop()
})

// The health of the server, on a page that watches it, read once.
function health(client: ReturnType<typeof makeQueryClient>) {
  const observer = new QueryObserver(client, { queryKey: keys.health, queryFn: () => "ok", enabled: false })
  const stop = observer.subscribe(() => undefined)
  client.setQueryData(keys.health, "ok")
  return { stale: () => client.getQueryState(keys.health)?.isInvalidated, stop }
}

function rollingBack(client: ReturnType<typeof makeQueryClient>, send: typeof fetch) {
  const settled: string[] = []
  const change = new MutationObserver(client, rollBackChange(send))
  const settle = (outcome: { kind: string }) => settled.push(`${outcome.kind}, read ${client.isFetching()}`)
  const run = (signal?: AbortSignal) =>
    change.mutate({ target: 2, tag: serverTag(3), sent: { key: "key-1", body: 2 }, signal, settle })
  return { settled, run }
}

test("a rollback settles the page first, then reads the first page again and marks the other keys stale", async () => {
  const { calls, lines, send } = server(
    () => json([row(3, true), row(2)]),
    () => json([row(1)]),
    () => json({ revision: 4, command: "c-4" }),
    () => json([row(4, true), row(3), row(2)]),
    () => json({ status: "ok" }),
  )
  const { client, list, stop } = await page(send)
  await list.fetchNextPage()
  const watched = health(client)
  const { settled, run } = rollingBack(client, send)
  await run()
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  assert.equal(lines()[2], "POST /api/revisions/2/rollback")
  assert.equal(headersOf(calls[2]).get("if-match"), serverTag(3))
  assert.equal(headersOf(calls[2]).get("idempotency-key"), "key-1")
  assert.deepEqual(lines().slice(3), ["GET /api/revisions?limit=200"])
  assert.deepEqual(list.getCurrentResult().data?.pages, [[row(4, true), row(3), row(2)]])
  assert.equal(watched.stale(), true)
  watched.stop()
  stop()
})

test("a rollback that meets a newer revision reads the first page again, and marks nothing else", async () => {
  const stale = () => problem(409, { type: "/problems/stale-revision", title: "Stale" })
  const { lines, send } = server(() => json([row(3, true), row(2)]), stale)
  const { client, stop } = await page(send)
  const watched = health(client)
  const { settled, run } = rollingBack(client, send)
  await run()
  await pause()
  assert.deepEqual(settled, ["conflict, read 0"])
  assert.deepEqual(lines(), [
    "GET /api/revisions?limit=200",
    "POST /api/revisions/2/rollback",
    "GET /api/revisions?limit=200",
  ])
  assert.equal(watched.stale(), false)
  watched.stop()
  stop()
})

test("a rollback that answers after the end of the session settles, and reads nothing", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(json({ revision: 4, command: "c" }))))
  const { lines, send } = server(
    () => json([row(3, true)]),
    () => held as unknown as Response,
  )
  const { client, stop } = await page(send)
  const { settled, run } = rollingBack(client, send)
  const rolling = run()
  await pause()
  session.clear()
  session.set(OPERATOR)
  release()
  await rolling
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  assert.deepEqual(lines(), ["GET /api/revisions?limit=200", "POST /api/revisions/2/rollback"])
  stop()
})

const FIRST = "GET /api/revisions?limit=200"
const POST = "POST /api/revisions/2/rollback"
const offline = () => {
  throw new TypeError("Failed to fetch")
}

// Each outcome of a rollback: a refusal, a replay of a refusal and a failure changed nothing, so
// only the list reads again. A rollback with no answer may have applied, so every answer goes
// stale. A page that closed takes no outcome and reads nothing.
const OUTCOMES: [string, (() => Response)[], AbortSignal | undefined, string[], string[], boolean][] = [
  [
    "refused",
    [() => problem(422, { type: "/problems/invalid-setting", title: "Bad" })],
    undefined,
    ["refused"],
    [POST, FIRST],
    false,
  ],
  [
    "a replay of a refusal",
    [() => problem(409, { type: "/problems/already-refused", title: "Refused" })],
    undefined,
    ["refused"],
    [POST, FIRST],
    false,
  ],
  [
    "failed",
    [() => problem(500, { type: "about:blank", title: "Internal" })],
    undefined,
    ["failed"],
    [POST, FIRST],
    false,
  ],
  ["unknown", [offline, offline, offline], undefined, ["unknown"], [POST, POST, POST, FIRST], true],
  ["aborted", [], AbortSignal.abort(), [], [], false],
]

for (const [name, answers, signal, settles, reads, stale] of OUTCOMES) {
  test(`a rollback that ends ${name} reads ${reads.length === 0 ? "nothing" : "again"}`, async () => {
    const { lines, send } = server(() => json([row(3, true), row(2)]), ...answers)
    const { client, stop } = await page(send)
    const watched = health(client)
    const { settled, run } = rollingBack(client, send)
    await run(signal)
    await pause()
    assert.deepEqual(
      settled,
      settles.map((kind) => `${kind}, read 0`),
    )
    assert.deepEqual(lines().slice(1), reads)
    assert.equal(watched.stale(), stale)
    watched.stop()
    stop()
  })
}

test("Read again keeps the first page on the screen while it reads it again, and drops the older pages", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(json([row(4, true), row(3)]))))
  const { lines, send } = server(
    () => json([row(3, true), row(2)]),
    () => json([row(1)]),
    () => held as unknown as Response,
  )
  const { client, list, stop } = await page(send)
  await list.fetchNextPage()
  const reading = restartPages(client, { queryKey: keys.revisions, exact: true })
  await pause()
  assert.deepEqual(list.getCurrentResult().data?.pages, [[row(3, true), row(2)]])
  assert.equal(list.getCurrentResult().isFetching, true)
  release()
  await reading
  assert.deepEqual(list.getCurrentResult().data?.pages, [[row(4, true), row(3)]])
  assert.deepEqual(lines(), [FIRST, "GET /api/revisions?before=2&limit=200", FIRST])
  stop()
})

test("a failed read again keeps the rows, with its problem", async () => {
  const { send } = server(
    () => json([row(3, true), row(2)]),
    () => problem(500, { type: "about:blank", title: "Internal" }),
  )
  const { client, list, stop } = await page(send)
  await restartPages(client, { queryKey: keys.revisions, exact: true })
  const result = list.getCurrentResult()
  assert.deepEqual(result.data?.pages, [[row(3, true), row(2)]])
  assert.equal(result.isRefetchError, true)
  assert.equal(result.error?.status, 500)
  stop()
})

test("a rollback that answers while an older page reads drops the late older page", async () => {
  let release: () => void = () => undefined
  const older = new Promise<Response>((resolve) => (release = () => resolve(json([row(1)]))))
  const { send } = server(
    () => json([row(3, true), row(2)]),
    () => older as unknown as Response,
    () => json({ revision: 4, command: "c-4" }),
    () => json([row(4, true), row(3), row(2)]),
  )
  const { client, list, stop } = await page(send)
  void list.fetchNextPage()
  await pause()
  const { run } = rollingBack(client, send)
  await run()
  await pause()
  release()
  await pause()
  assert.deepEqual(list.getCurrentResult().data?.pages, [[row(4, true), row(3), row(2)]])
  stop()
})
