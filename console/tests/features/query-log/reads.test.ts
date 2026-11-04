import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import type { LogState } from "../../../features/query-log/log.ts"
import { clearChange, logQuery, pollLog, readNewest, readOlder } from "../../../features/query-log/reads.ts"
import { keys } from "../../../lib/api/keys.ts"
import type { LogFilters } from "../../../lib/polling/log-filters.ts"
import type { Query } from "../../../lib/api/queries.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem } from "../../helpers.ts"

const NOW = 1_760_000_000_000
// The size of a page of the filters of these tests.
const PAGE_SIZE = 100
const ALL = { range: "all", device: null, sort: "time", order: "desc", size: 100 } as const
const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }

afterEach(() => {
  session.clear()
})

function row(at: number, name: string): Query {
  return {
    at,
    id: 1,
    kind: "query",
    name,
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1000,
    source: "cache",
    policy: "applied",
    extended_errors: [],
  }
}

const page =
  (...rows: Query[]) =>
  () =>
    json({ rows, dropped_in_range: 0, limit: 100 })

// A server that answers each call with the next answer of its list, and keeps the method, the
// path and the query of each call. An answer can wait for a promise of the test.
function server(...answers: (() => Response | Promise<Response>)[]) {
  const urls: string[] = []
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    const url = new URL(request.url)
    urls.push(`${request.method} ${url.pathname}${url.search}`)
    return (answers.shift() ?? page())()
  }
  return { urls, send: send as typeof fetch }
}

const pause = () => new Promise((resolve) => setTimeout(resolve, 20))
const signal = () => new AbortController().signal
const names = (state: LogState | undefined) => state?.rows.map((each) => each.name)

function watch(send: typeof fetch, filters: LogFilters = ALL, client = makeQueryClient()) {
  const observer = new QueryObserver(client, logQuery(filters, send))
  const stop = observer.subscribe(() => undefined)
  const data = () => client.getQueryData<LogState>(keys.queryPage(filters))
  return { client, observer, stop, data }
}

// ADR-019. A poll merges its newer rows into the first page, and never reads the first page
// again, so the rows of "Load older queries" stay.
test("the older rows stay after a poll", async () => {
  const { urls, send } = server(
    page(row(NOW, "a"), row(NOW - 1, "b")),
    page(row(NOW - 1, "b"), row(NOW - 2, "c")),
    page(row(NOW + 1, "new"), row(NOW, "a")),
  )
  const { client, stop, data } = watch(send)
  await pause()
  assert.equal(await readOlder(client, ALL, signal(), send), null)
  assert.deepEqual(names(data()), ["a", "b", "c"])
  assert.equal(await pollLog(client, ALL, () => true, signal(), send), null)
  assert.deepEqual(names(data()), ["new", "a", "b", "c"])
  assert.deepEqual(urls, [
    `GET /api/queries?limit=${PAGE_SIZE}`,
    `GET /api/queries?to=${NOW - 1}&limit=${PAGE_SIZE}`,
    `GET /api/queries?from=${NOW}&limit=${PAGE_SIZE}`,
  ])
  stop()
})

// The page polls at once on open. With no row yet, the poll joins the read of the first page.
test("a poll with no row joins the read of the first page", async () => {
  const { urls, send } = server(page(row(NOW, "a")))
  const { client, stop, data } = watch(send)
  assert.equal(await pollLog(client, ALL, () => true, signal(), send), null)
  assert.deepEqual(names(data()), ["a"])
  assert.equal(urls.length, 1)
  stop()
})

test("a failed poll keeps the rows and gives its problem", async () => {
  const { send } = server(page(row(NOW, "a")), () => problem(503, { type: "/problems/no-log", title: "No log" }))
  const { client, stop, data } = watch(send)
  await pause()
  const failed = await pollLog(client, ALL, () => true, signal(), send)
  assert.equal(failed?.status, 503)
  assert.deepEqual(names(data()), ["a"])
  stop()
})

test("the poll reads nothing while the table is full", async () => {
  const full = Array.from({ length: PAGE_SIZE }, (_, index) => row(NOW + PAGE_SIZE - index, `n${index}`))
  const { urls, send } = server(page(row(NOW, "a")), page(...full))
  const { client, stop, data } = watch(send)
  await pause()
  await pollLog(client, ALL, () => false, signal(), send)
  assert.equal(data()?.full, true)
  await pollLog(client, ALL, () => false, signal(), send)
  assert.equal(urls.length, 2)
  stop()
})

// A clear resets the first page while a poll runs. The answer of the poll no longer fits, and the
// read of the reset is not stopped.
test("a poll that answers after a reset changes nothing, and the new first page lands", async () => {
  let answer: (response: Response) => void = () => undefined
  const held = new Promise<Response>((resolve) => (answer = resolve))
  const { send } = server(page(row(NOW, "a")), () => held, page(row(NOW + 5, "fresh")))
  const { client, stop, data } = watch(send)
  await pause()
  const polled = pollLog(client, ALL, () => true, signal(), send)
  await pause()
  const reset = client.resetQueries({ queryKey: keys.queries })
  answer(json({ rows: [row(NOW + 1, "new")], dropped_in_range: 0, limit: 100 }))
  await Promise.all([polled, reset])
  assert.deepEqual(names(data()), ["fresh"])
  stop()
})

test("an older read with no step left marks the log complete", async () => {
  const { urls, send } = server(page(row(NOW, "a")))
  const client = makeQueryClient()
  const filters = { range: "1h", device: null, sort: "time", order: "desc", size: 100 } as const
  const stop = new QueryObserver(client, logQuery(filters, send)).subscribe(() => undefined)
  await pause()
  client.setQueryData<LogState>(
    keys.queryPage(filters),
    (state) => state && { ...state, rows: [row(1, "old")], complete: false },
  )
  assert.equal(await readOlder(client, filters, signal(), send), null)
  assert.equal(client.getQueryData<LogState>(keys.queryPage(filters))?.complete, true)
  assert.equal(urls.length, 1)
  stop()
})

test("a failed older read keeps the rows and gives its problem, and a stopped one gives nothing", async () => {
  const { send } = server(page(row(NOW, "a")), () => problem(500, { type: "/problems/x", title: "X" }))
  const { client, stop, data } = watch(send)
  await pause()
  assert.equal((await readOlder(client, ALL, signal(), send))?.status, 500)
  const stopped = new AbortController()
  stopped.abort()
  assert.equal(await readOlder(client, ALL, stopped.signal, send), null)
  assert.deepEqual(names(data()), ["a"])
  stop()
})

test("show the newest replaces the rows with a new first page", async () => {
  const { send } = server(page(row(NOW, "a")), page(row(NOW + 9, "top")))
  const { client, stop, data } = watch(send)
  await pause()
  assert.equal(await readNewest(client, ALL, signal(), send), null)
  assert.deepEqual(names(data()), ["top"])
  stop()
})

// A clear while "Show the newest" reads: the reset reads the first page, and the late answer of
// "Show the newest" does not bring the cleared rows back.
test("a late answer of show the newest after a clear keeps the rows of the reset", async () => {
  session.set(OPERATOR)
  let answer: (response: Response) => void = () => undefined
  const held = new Promise<Response>((resolve) => (answer = resolve))
  const cleared = () => json({ column: "name", rows: 1, still_carried: 0 })
  const { send } = server(page(row(NOW, "a")), () => held, cleared, page(row(NOW + 5, "reset")))
  const { client, stop, data } = watch(send)
  await pause()
  const newest = readNewest(client, ALL, signal(), send)
  await pause()
  const clear = new MutationObserver(
    client,
    clearChange(() => undefined, send),
  )
  await clear.mutate({ column: "name", purge: false })
  await pause()
  assert.deepEqual(names(data()), ["reset"])
  answer(json({ rows: [row(NOW, "a")], dropped_in_range: 0, limit: 100 }))
  assert.equal(await newest, null)
  assert.deepEqual(names(data()), ["reset"])
  stop()
})

test("a clear reads the first page again, and a refusal or an old session reads nothing", async () => {
  session.set(OPERATOR)
  const cleared = () => json({ column: "name", rows: 2, still_carried: 0 })
  const refused = () => problem(403, { type: "/problems/forbidden", title: "No" })
  let answer: (response: Response) => void = () => undefined
  const held = new Promise<Response>((resolve) => (answer = resolve))
  const { urls, send } = server(page(row(NOW, "a")), cleared, page(), refused, () => held)
  const { client, stop, data } = watch(send)
  await pause()
  const answered: boolean[] = []
  const clear = new MutationObserver(
    client,
    clearChange((result) => answered.push(result.ok), send),
  )
  await clear.mutate({ column: "name", purge: false })
  await pause()
  assert.deepEqual(names(data()), [])
  await clear.mutate({ column: "name", purge: false })
  const late = clear.mutate({ column: "name", purge: false })
  await pause()
  session.set(OPERATOR)
  answer(cleared())
  await late
  await pause()
  assert.deepEqual(answered, [true, false, true])
  assert.equal(urls.filter((url) => url.startsWith("GET")).length, 2)
  stop()
})

// A page of a sort, with the cursors of the server.
const sortedPage =
  (cursors: { before?: string; after: string }, ...rows: Query[]) =>
  () =>
    json({ rows, dropped_in_range: 0, limit: 100, ...cursors })

const SLOWEST = { range: "all", device: null, sort: "duration", order: "desc", size: 100 } as const

test("a change of sort drops the cursor of the old sort and reads its own first page", async () => {
  const { urls, send } = server(
    sortedPage({ before: "b1", after: "a1" }, row(NOW, "slow")),
    sortedPage({ after: "a1" }, row(NOW - 5, "less")),
    sortedPage({ before: "c1", after: "a1" }, row(NOW - 5, "less")),
  )
  const slowest = watch(send, SLOWEST)
  await pause()
  assert.equal(await readOlder(slowest.client, SLOWEST, signal(), send), null)
  assert.deepEqual(names(slowest.data()), ["slow", "less"])
  assert.equal(slowest.data()?.complete, true)
  const fastest = watch(send, { ...SLOWEST, order: "asc", size: 100 }, slowest.client)
  await pause()
  assert.deepEqual(urls, [
    "GET /api/queries?limit=100&sort=duration&order=desc",
    "GET /api/queries?limit=100&sort=duration&order=desc&before=b1",
    "GET /api/queries?limit=100&sort=duration&order=asc",
  ])
  assert.deepEqual(fastest.data()?.cursor, { before: "c1", after: "a1", fresh: 0 })
  assert.notDeepEqual(keys.queryPage(SLOWEST), keys.queryPage({ ...SLOWEST, order: "asc", size: 100 }))
  slowest.stop()
  fastest.stop()
})

test("a poll under a sort counts the new rows, and sort again reads the first page", async () => {
  const { urls, send } = server(
    sortedPage({ after: "a1" }, row(NOW, "a")),
    sortedPage({ after: "a2" }, row(NOW + 2, "n"), row(NOW + 1, "m")),
    sortedPage({ after: "a3" }, row(NOW + 2, "n"), row(NOW, "a"), row(NOW + 1, "m")),
  )
  const { client, stop, data } = watch(send, SLOWEST)
  await pause()
  assert.equal(await pollLog(client, SLOWEST, () => true, signal(), send), null)
  assert.equal(urls[1], "GET /api/queries?limit=100&sort=duration&order=desc&after=a1")
  assert.deepEqual(names(data()), ["a"])
  assert.equal(data()?.cursor?.fresh, 2)
  assert.equal(await readNewest(client, SLOWEST, signal(), send), null)
  assert.deepEqual(names(data()), ["n", "a", "m"])
  assert.deepEqual(data()?.cursor, { before: null, after: "a3", fresh: 0 })
  stop()
})

// "Sort again" replaces the rows that it started from, even when a poll or a next page lands
// while it reads.
for (const between of ["count", "next page"] as const) {
  test(`sort again keeps its first page when a ${between} lands while it reads`, async () => {
    let answer: (response: Response) => void = () => undefined
    const held = new Promise<Response>((resolve) => (answer = resolve))
    const { send } = server(
      sortedPage({ before: "b1", after: "a1" }, row(NOW, "a")),
      () => held,
      sortedPage({ after: "a2" }, row(NOW - 1, "b")),
    )
    const { client, stop, data } = watch(send, SLOWEST)
    await pause()
    const again = readNewest(client, SLOWEST, signal(), send)
    await pause()
    if (between === "count") await pollLog(client, SLOWEST, () => true, signal(), send)
    else await readOlder(client, SLOWEST, signal(), send)
    assert.notDeepEqual(names(data()), ["top"])
    answer(json({ rows: [row(NOW + 1, "top")], dropped_in_range: 0, limit: 100, after: "a3" }))
    assert.equal(await again, null)
    assert.deepEqual(names(data()), ["top"])
    assert.deepEqual(data()?.cursor, { before: null, after: "a3", fresh: 0 })
    stop()
  })
}

// A cursor that the server refuses reads the first page again, with no problem for the page.
for (const read of ["count", "next page"] as const) {
  test(`a refused cursor of the ${read} reads the first page again`, async () => {
    const refused = () => problem(400, { type: "/problems/bad-cursor", title: "The cursor cannot be read" })
    const { urls, send } = server(
      sortedPage({ before: "b1", after: "a1" }, row(NOW, "a")),
      refused,
      sortedPage({ after: "a9" }, row(NOW + 1, "fresh")),
    )
    const { client, stop, data } = watch(send, SLOWEST)
    await pause()
    const given =
      read === "count"
        ? await pollLog(client, SLOWEST, () => true, signal(), send)
        : await readOlder(client, SLOWEST, signal(), send)
    assert.equal(given, null)
    await pause()
    assert.equal(urls[2], "GET /api/queries?limit=100&sort=duration&order=desc")
    assert.deepEqual(names(data()), ["fresh"])
    stop()
  })
}
