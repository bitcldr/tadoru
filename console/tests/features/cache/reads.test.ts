import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { InfiniteQueryObserver, MutationObserver } from "@tanstack/query-core"

import { cacheQuery, flushChange } from "../../../features/cache/reads.ts"
import { alertProblem } from "../../../features/cache/view.ts"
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

function watch(send: typeof fetch) {
  const client = makeQueryClient()
  const observer = new InfiniteQueryObserver(client, cacheQuery("example.com.", send))
  const stop = observer.subscribe(() => undefined)
  return { client, observer, stop }
}

test("the cache reads the next page of the names below with the more of the page before", async () => {
  const { urls, send } = server(
    () => json(view(["a"], "a")),
    () => json(view(["b"], null)),
  )
  const { observer, stop } = watch(send)
  await pause()
  assert.equal(observer.getCurrentResult().hasNextPage, true)
  await observer.fetchNextPage()
  assert.deepEqual(urls, ["GET /api/cache?name=example.com.", "GET /api/cache?name=example.com.&after=a"])
  const joined = observer.getCurrentResult().data
  assert.deepEqual(
    joined?.below.map((entry) => entry.label),
    ["a", "b"],
  )
  assert.equal(joined?.more, null)
  assert.equal(observer.getCurrentResult().hasNextPage, false)
  stop()
})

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

// "Read again" reads the first page, then each next page with the more of the new page before.
test("Read again reads each page again with the more of the new pages", async () => {
  const { urls, send } = server(
    () => json(view(["a"], "a")),
    () => json(view(["b"], null)),
    () => json(view(["a", "a2"], "a2")),
    () => json(view(["c"], null)),
  )
  const { observer, stop } = watch(send)
  await pause()
  await observer.fetchNextPage()
  await observer.refetch()
  assert.deepEqual(urls.slice(2), ["GET /api/cache?name=example.com.", "GET /api/cache?name=example.com.&after=a2"])
  assert.deepEqual(labels(observer), ["a", "a2", "c"])
  stop()
})

test("Read again stops after the first page when the new first page has no more", async () => {
  const { urls, send } = server(
    () => json(view(["a"], "a")),
    () => json(view(["b"], null)),
    () => json(view(["a"], null)),
  )
  const { observer, stop } = watch(send)
  await pause()
  await observer.fetchNextPage()
  await observer.refetch()
  assert.equal(urls.length, 3)
  assert.deepEqual(labels(observer), ["a"])
  assert.equal(observer.getCurrentResult().hasNextPage, false)
  stop()
})

test("a failed Show more keeps the view, and its problem shows in no alert, also while Read again runs", async () => {
  const failure = () => problem(500, { type: "about:blank", title: "Broken" })
  let release: (response: Response) => void = () => undefined
  const held = () => new Promise<Response>((resolve) => (release = resolve))
  const { send } = server(() => json(view(["a"], "a")), failure, held)
  const { observer, stop } = watch(send)
  await pause()
  await observer.fetchNextPage()
  const failed = observer.getCurrentResult()
  assert.equal(failed.isFetchNextPageError, true)
  assert.equal(failed.hasNextPage, true)
  assert.deepEqual(labels(observer), ["a"])
  assert.equal(alertProblem(failed), null)

  const again = observer.refetch()
  await pause()
  assert.equal(observer.getCurrentResult().isRefetching, true)
  assert.equal(alertProblem(observer.getCurrentResult()), null, "the old problem hides while the read runs")
  release(json(view(["a"], null)))
  await again
  stop()
})

test("a 429 of Show more is read once more after a second", async () => {
  const { urls, send } = server(
    () => json(view(["a"], "a")),
    busy,
    () => json(view(["b"], null)),
  )
  const { observer, stop } = watch(send)
  await pause()
  await observer.fetchNextPage()
  assert.equal(urls.length, 3)
  assert.deepEqual(labels(observer), ["a", "b"])
  stop()
})

test("the alert shows the problem of a failed read of the name", () => {
  const error = { type: "console/network", title: "No answer", status: 0 }
  assert.equal(alertProblem({ error, isFetchNextPageError: false, isRefetching: false }), error)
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

test("a flush tells its answer, then reads the name again from its first page", async () => {
  const { observer, change, told, urls, stop } = flushing(
    () => json(view(["b"], null)),
    () => json(FLUSHED),
    () => json(view(["c"], null)),
  )
  await pause()
  await observer.fetchNextPage()
  await change.mutate({ kind: "all" })
  await pause()
  assert.deepEqual(told, [true])
  assert.deepEqual(urls.slice(2), ["POST /api/cache/flush", "GET /api/cache?name=example.com."])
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
