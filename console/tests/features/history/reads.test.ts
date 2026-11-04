// 07-server-state.md, "What each rule of today becomes": the pages of the History page are an
// infinite query, and the rollback is a mutation that resets them.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { InfiniteQueryObserver, MutationObserver, QueryObserver } from "@tanstack/query-core"

import {
  closePreview,
  differenceQuery,
  restartPreview,
  revisionsQuery,
  rollBackChange,
} from "../../../features/history/reads.ts"
import { previewOfPages, READING } from "../../../features/history/preview.ts"
import { keys, restartPages } from "../../../lib/api/keys.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { type Difference, newestRevisionsQuery, type Revision } from "../../../lib/api/revisions.ts"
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

// The preview of a rollback: the difference of a revision, page by page, with the `next` of a page as
// the page parameter of the next one.
const filesPage = (file: string, next?: string, running = 43, tag = '"43.a"'): Difference => ({
  revision: 38,
  running,
  tag,
  files: [{ file, change: "added" }],
  ...(next === undefined ? {} : { next }),
})

function preview(answers: (() => Response | Promise<Response>)[]) {
  const { calls, send } = stubFetch(() => (answers.shift() ?? (() => json(filesPage("late.toml"))))() as Response)
  const client = makeQueryClient()
  const observer = new InfiniteQueryObserver(client, differenceQuery(38, send))
  const stop = observer.subscribe(() => undefined)
  const shown = () => previewOfPages(observer.getCurrentResult())
  const urls = () => calls.map((call) => call.url)
  return { client, observer, stop, shown, urls, send }
}

const filesOf = (shown: ReturnType<typeof previewOfPages>) =>
  shown.kind === "ready" ? shown.files.map((file) => file.file) : shown.kind

test("the preview reads its first page under the key of the revision, and each next page after the last", async () => {
  const { client, observer, stop, shown, urls } = preview([
    () => json(filesPage("a.toml", "a.toml")),
    () => json(filesPage("b.toml")),
  ])
  assert.deepEqual(shown(), READING)
  await pause()
  assert.ok(client.getQueryCache().find({ queryKey: ["revisions", "difference", "38"], exact: true }))
  assert.deepEqual(filesOf(shown()), ["a.toml"])
  const more = observer.fetchNextPage()
  assert.equal(shown().kind, "ready", "a next page keeps the files on the screen while it reads")
  await more
  assert.deepEqual(filesOf(shown()), ["a.toml", "b.toml"])
  assert.equal(observer.getCurrentResult().hasNextPage, false)
  assert.deepEqual(urls(), [
    "/api/revisions/38/difference?limit=200",
    "/api/revisions/38/difference?limit=200&after=a.toml",
  ])
  stop()
})

test("a failed next page keeps the files with its problem, and a first page of 404 is a server with no preview", async () => {
  const busy = { type: "/problems/busy-comparing", title: "Busy" }
  const failing = preview([() => json(filesPage("a.toml", "a.toml")), () => problem(503, busy)])
  await pause()
  await failing.observer.fetchNextPage()
  const kept = failing.shown()
  assert.deepEqual(filesOf(kept), ["a.toml"])
  assert.equal(kept.kind === "ready" && kept.problem?.type, busy.type)
  failing.stop()
  const old = preview([() => problem(404, { type: "about:blank", title: "Not Found", detail: "gone" })])
  await pause()
  assert.deepEqual(old.shown(), { kind: "unknown", detail: "gone" })
  old.stop()
})

// A change that lands between two pages makes the files of the pages before out of date. The
// preview then reads its first page alone again.
test("a next page of another running revision, or a 503 unavailable, starts the preview again from the first page", async () => {
  for (const second of [
    () => json(filesPage("b.toml", undefined, 44, '"44.b"')),
    () => problem(503, { type: "/problems/unavailable", title: "Unavailable" }),
  ]) {
    const { client, observer, stop, shown, urls } = preview([
      () => json(filesPage("a.toml", "a.toml")),
      second,
      () => json(filesPage("c.toml", undefined, 44, '"44.b"')),
    ])
    await pause()
    await observer.fetchNextPage()
    assert.deepEqual(shown(), { kind: "again" })
    void restartPreview(client, 38)
    assert.deepEqual(shown(), READING)
    await pause()
    assert.deepEqual(filesOf(shown()), ["c.toml"])
    assert.equal(urls().at(-1), "/api/revisions/38/difference?limit=200")
    stop()
  }
})

// A move from a settings form to the History page, or back, drops the observer of one page and
// adds the one of the other in one commit. The two pages keep two entries, so neither takes the
// answer of the other.
test("the History page opened from a settings form shows its own loading state", async () => {
  const { send } = stubFetch(() => json([row(9, true), row(8)]))
  const client = makeQueryClient()
  const stopForm = new QueryObserver(client, newestRevisionsQuery(send)).subscribe(() => undefined)
  await pause()
  const list = new InfiniteQueryObserver(client, revisionsQuery(send))
  stopForm()
  const stopList = list.subscribe(() => undefined)
  assert.equal(list.getCurrentResult().status, "pending")
  assert.equal(list.getCurrentResult().data, undefined)
  stopList()
})

test("a settings form opened from the History page reads only the newest page", async () => {
  const pages = [[row(9, true), row(8)], [row(7)]]
  const { calls, send } = stubFetch(() => json(pages.shift() ?? [row(9, true)]))
  const client = makeQueryClient()
  const list = new InfiniteQueryObserver(client, revisionsQuery(send))
  const stopList = list.subscribe(() => undefined)
  await pause()
  await list.fetchNextPage()
  assert.equal(list.getCurrentResult().data?.pages.length, 2)
  const before = calls.length
  const form = new QueryObserver(client, newestRevisionsQuery(send))
  stopList()
  const stopForm = form.subscribe(() => undefined)
  await pause()
  assert.deepEqual(
    calls.slice(before).map((call) => call.url),
    ["/api/revisions?limit=200"],
  )
  stopForm()
})

// A second question about the same revision starts at the first page, with none of the files of the
// question before.
test("a question closed and asked again about the same revision reads its first page alone", async () => {
  const { observer, stop, shown, urls, client, send } = preview([
    () => json(filesPage("a.toml", "a.toml")),
    () => json(filesPage("b.toml")),
    () => json(filesPage("c.toml")),
  ])
  await pause()
  await observer.fetchNextPage()
  assert.deepEqual(filesOf(shown()), ["a.toml", "b.toml"])
  observer.setOptions({ ...differenceQuery(38), enabled: false })
  await closePreview(client, 38)
  stop()
  const again = new InfiniteQueryObserver(client, differenceQuery(38, send))
  assert.equal(again.getCurrentResult().data, undefined)
  const stopAgain = again.subscribe(() => undefined)
  await pause()
  assert.deepEqual(filesOf(previewOfPages(again.getCurrentResult())), ["c.toml"])
  assert.equal(urls().length, 3)
  assert.equal(urls().at(-1), "/api/revisions/38/difference?limit=200")
  stopAgain()
})

// Only a failed next page keeps the files. A failed read of the first page again shows its failure,
// and no old file as current.
test("a failed read of the preview again shows the failure, not the files before", async () => {
  const { observer, stop, shown } = preview([
    () => json(filesPage("a.toml", "a.toml")),
    () => problem(500, { type: "about:blank", title: "Down" }),
  ])
  await pause()
  assert.deepEqual(filesOf(shown()), ["a.toml"])
  await observer.refetch()
  assert.equal(shown().kind, "failed")
  stop()
})
