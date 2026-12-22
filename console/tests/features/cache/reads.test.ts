import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { InfiniteQueryObserver, MutationObserver, QueryObserver } from "@tanstack/query-core"

import { cacheQuery, flushChange, searchQuery } from "../../../features/cache/reads.ts"
import type { CacheView } from "../../../lib/api/cache.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }
const TOTALS = {
  answers: { names: 2, bytes: 100 },
  tailored: { answers: 0 },
  delegations: { cuts: 0 },
  spans: { zones: 0 },
}
const FLUSHED = { flushed: { answers: 1, tailored: 0, delegations: 0, links: 0, spans: 0 } }

afterEach(() => {
  session.clear()
})

function view(labels: string[], more: string | null): CacheView {
  const below = labels.map((label) => ({ label, names: 1 }))
  return { name: "example.com.", entries: [], below, more, names_hidden: false, totals: TOTALS } as unknown as CacheView
}

// A server that answers each call with the next answer of its list, and keeps the path and the
// query of each call.
function server(...answers: (() => Response | Promise<Response>)[]) {
  const urls: string[] = []
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    const url = new URL(request.url)
    urls.push(`${request.method} ${url.pathname}${url.search}`)
    return (answers.shift() ?? (() => json(view([], null))))()
  }
  return { urls, send: send as typeof fetch }
}

const busy = () => problem(429, { type: "/problems/busy", title: "A browse runs", status: 429 })
const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))
const NAME = "GET /api/cache?name=example.com.&limit=1000&order=most-names"

function watch(send: typeof fetch, name = "example.com.", client = makeQueryClient()) {
  const observer = new QueryObserver(client, cacheQuery(name, "most-names", send))
  const stop = observer.subscribe(() => undefined)
  return { client, observer, stop }
}

// A browse that the page stopped still runs on the server, so the next browse can get a 429.
test("a 429 of a read is read once more after a second, and a second 429 shows", async () => {
  const { urls, send } = server(busy, busy)
  const { observer, stop } = watch(send)
  await pause(1200)
  assert.equal(urls.length, 2)
  assert.equal(observer.getCurrentResult().error?.status, 429)
  stop()
})

const labels = (observer: ReturnType<typeof watch>["observer"]) =>
  observer.getCurrentResult().data?.below.map((entry) => entry.label)

// The server reads the cache for one request at a time. So the reads of the list and of the open
// name go one after the other, and none of them is refused.
test("two reads of the page go one after the other", async () => {
  let release: (response: Response) => void = () => undefined
  const { urls, send } = server(
    () => new Promise<Response>((resolve) => (release = resolve)),
    () => json(view(["b"], null)),
  )
  const first = watch(send, "com.")
  const second = watch(send, "example.com.", first.client)
  await pause()
  assert.equal(urls.length, 1, "the second read waits")
  release(json(view(["a"], null)))
  await pause()
  assert.equal(urls.length, 2)
  assert.deepEqual([labels(first.observer), labels(second.observer)], [["a"], ["b"]])
  first.stop()
  second.stop()
})

// A read that the user left must not hold the reads after it, also where its answer never comes.
test("a read that the page stopped lets the next read go", async () => {
  const { urls, send } = server(
    () => new Promise<Response>(() => undefined),
    () => json(view(["b"], null)),
  )
  const left = watch(send, "com.")
  await pause()
  left.stop()
  const next = watch(send, "example.com.", left.client)
  await pause()
  assert.equal(urls.length, 2)
  assert.deepEqual(labels(next.observer), ["b"])
  next.stop()
})

// A read whose answer never comes ends at its deadline while the page still wants it, so it holds
// neither the reads after it nor "Read again".
test("a read with no answer ends at its deadline and lets the next read go", async () => {
  const { urls, send } = server(
    () => new Promise<Response>(() => undefined),
    () => json(view(["b"], null)),
  )
  const client = makeQueryClient()
  const stuck = new QueryObserver(client, cacheQuery("com.", "most-names", send, 60))
  const next = new QueryObserver(client, cacheQuery("example.com.", "most-names", send, 60))
  const stops = [stuck, next].map((each) => each.subscribe(() => undefined))
  await pause(120)
  assert.equal(stuck.getCurrentResult().error?.type, "console/network")
  assert.equal(urls.length, 2)
  assert.deepEqual(
    next.getCurrentResult().data?.below.map((entry) => entry.label),
    ["b"],
  )
  stops.forEach((stop) => stop())
})

const found = (names: string[], more: string | null) =>
  json({ names: names.map((name) => ({ name, types: [] })), more, total: 3, failed: 1, stale: 0, names_hidden: false })

test("a search reads its next page with the more of the page before, and joins the names", async () => {
  const { urls, send } = server(
    () => found(["a.example."], "a.example."),
    () => found(["b.example."], null),
  )
  const observer = new InfiniteQueryObserver(makeQueryClient(), searchQuery("example", "failed", send))
  const stop = observer.subscribe(() => undefined)
  await pause()
  await observer.fetchNextPage()
  assert.deepEqual(urls, [
    "GET /api/cache/names?text=example&state=failed",
    "GET /api/cache/names?text=example&state=failed&after=a.example.",
  ])
  const joined = observer.getCurrentResult().data
  assert.deepEqual(
    joined?.names.map((each) => each.name),
    ["a.example.", "b.example."],
  )
  assert.equal(joined?.total, 3)
  assert.equal(observer.getCurrentResult().hasNextPage, false)
  stop()
})

// The setting of the privacy can change between two pages. The names of the pages before must go.
test("a page that hides the names drops the names of the pages before", async () => {
  const hidden = { names: [], more: null, total: 0, failed: 0, stale: 0, names_hidden: true }
  const { send } = server(
    () => found(["a.example."], "a.example."),
    () => json(hidden),
  )
  const observer = new InfiniteQueryObserver(makeQueryClient(), searchQuery("example", null, send))
  const stop = observer.subscribe(() => undefined)
  await pause()
  await observer.fetchNextPage()
  assert.deepEqual(observer.getCurrentResult().data, hidden)
  stop()
})

// The list of before the change still holds names, so it goes too, and the page reads it again.
test("an answer that hides the names drops the other answers that hold names", async () => {
  const hiddenView = { ...view([], null), names_hidden: true }
  const { urls, send } = server(
    () => json(view(["a"], null)),
    () => json({ names: [], more: null, total: 0, failed: 0, stale: 0, names_hidden: true }),
    () => json(hiddenView),
  )
  const list = watch(send)
  await pause()
  assert.deepEqual(labels(list.observer), ["a"])
  const search = new InfiniteQueryObserver(list.client, searchQuery("example", null, send))
  const stop = search.subscribe(() => undefined)
  await pause(60)
  assert.deepEqual(labels(list.observer), [])
  assert.deepEqual(urls, [NAME, "GET /api/cache/names?text=example", NAME], "each is read once more, and no more")
  stop()
  list.stop()
})

function flushing(...answers: (() => Response)[]) {
  session.set(OPERATOR)
  const { urls, send } = server(() => json(view(["a"], "a")), ...answers)
  const watched = watch(send)
  const told: boolean[] = []
  const change = new MutationObserver(
    watched.client,
    flushChange((result) => told.push(result.ok), send),
  )
  return { ...watched, urls, change, told }
}

test("a flush tells its answer, then reads the name again", async () => {
  const { observer, change, told, urls, stop } = flushing(
    () => json(FLUSHED),
    () => json(view(["c"], null)),
  )
  await pause()
  await change.mutate({ kind: "all" })
  await pause()
  assert.deepEqual(told, [true])
  assert.deepEqual(urls.slice(1), ["POST /api/cache/flush", NAME])
  assert.deepEqual(
    observer.getCurrentResult().data?.below.map((entry) => entry.label),
    ["c"],
  )
  stop()
})

test("a flush refused with a 429 changed nothing, so the page reads nothing again", async () => {
  const { change, told, urls, stop } = flushing(() =>
    problem(429, { type: "/problems/busy", title: "A flush runs", status: 429 }),
  )
  await pause()
  await change.mutate({ kind: "all" })
  await pause()
  assert.deepEqual(told, [false])
  assert.deepEqual(urls.slice(1), ["POST /api/cache/flush"])
  stop()
})

test("a flush that answers after the session ended reads nothing again", async () => {
  const { change, urls, stop } = flushing(() => json(FLUSHED))
  await pause()
  const sent = change.mutate({ kind: "all" })
  session.clear()
  await sent
  await pause()
  assert.deepEqual(urls.slice(1), ["POST /api/cache/flush"])
  stop()
})
