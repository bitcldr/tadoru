import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import type { LogPage } from "../../../features/query-log/log.ts"
import {
  clearChange,
  leaveNewest,
  offeredQuery,
  pageKey,
  pageQuery,
  pollLog,
  readNewest,
  restartLog,
  shownProblem,
} from "../../../features/query-log/reads.ts"
import { type LogFilters, logSearch, parseFilters } from "../../../lib/polling/log-filters.ts"
import { parseSearch } from "../../../lib/nav-target.ts"
import type { Query } from "../../../lib/api/queries.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import * as session from "../../../lib/session/store.ts"
import { topQuery } from "../../../features/overview/reads.ts"
import { heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const NOW = 1_760_000_000_000
const ALL: LogFilters = { ...parseFilters({}), range: "all" }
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

// An answer of the server: its rows, the cursors and the limit that it used.
const page =
  (cursors: { before?: string; after?: string; caught_up?: boolean }, ...rows: Query[]) =>
  () =>
    json({ rows, dropped_in_range: 0, after: "a1", caught_up: true, limit: 100, ...cursors })

// A server that answers each call with the next answer of its list, and keeps the method, the
// path and the query of each call. An answer can wait for a promise of the test.
function server(...answers: (() => Response | Promise<Response>)[]) {
  const urls: string[] = []
  const send = async (input: RequestInfo | URL) => {
    const request = input as Request
    const url = new URL(request.url)
    urls.push(`${request.method} ${url.pathname}${url.search}`)
    return (answers.shift() ?? page({}))()
  }
  return { urls, send: send as typeof fetch }
}

// An answer that waits until the test gives it.
function heldAnswer() {
  let give: (response: Response) => void = () => undefined
  const held = new Promise<Response>((resolve) => (give = resolve))
  return { held: () => held, give }
}

const pause = () => new Promise((resolve) => setTimeout(resolve, 20))
const signal = () => new AbortController().signal
const names = (state: LogPage | undefined) => state?.rows.map((each) => each.name)
const TOP = { newest: true, atTop: true }
const DOWN = { newest: true, atTop: false }

// The query of one page, watched as the panel watches it with useQueries.
function watch(
  send: typeof fetch,
  filters: LogFilters = ALL,
  client = makeQueryClient(),
  before: string | null = null,
) {
  const observer = new QueryObserver(client, pageQuery(filters, before, send))
  const stop = observer.subscribe(() => undefined)
  const data = () => client.getQueryData<LogPage>(pageKey(filters, before))
  return { client, observer, stop, data }
}

// ADR-053. The walk keeps the pages between the newest one and the one that shows, as disabled
// queries. "Newer" enables such a page again, and its cursor gives the same rows, so it reads
// nothing.
test("Newer shows a page of the walk again with no read", async () => {
  const { urls, send } = server(page({ before: "b1" }, row(NOW, "a")), page({ before: "b2" }, row(NOW - 1, "b")))
  const newest = watch(send)
  const { client } = newest
  await pause()
  const older = watch(send, ALL, client, "b1")
  await pause()
  assert.deepEqual(names(older.data()), ["b"])
  older.observer.setOptions({ ...pageQuery(ALL, "b1", send), enabled: false })
  const oldest = watch(send, ALL, client, "b2")
  await pause()
  oldest.stop()
  older.observer.setOptions({ ...pageQuery(ALL, "b1", send), enabled: true })
  await pause()
  assert.deepEqual(names(older.data()), ["b"])
  assert.deepEqual(urls, [
    "GET /api/queries?limit=100",
    "GET /api/queries?limit=100&before=b1",
    "GET /api/queries?limit=100&before=b2",
  ])
  assert.equal(client.getQueryData(pageKey(ALL, "b2")), undefined)
  newest.stop()
  older.stop()
})

// The page polls at once on open, and the poll joins the read of the newest page.
test("the poll at the top reads the newest page again, and joins a read in flight", async () => {
  const { urls, send } = server(page({}, row(NOW, "a")), page({ after: "a2" }, row(NOW + 1, "new"), row(NOW, "a")))
  const { client, stop, data } = watch(send)
  assert.equal(await pollLog(client, ALL, TOP, signal(), send), null)
  assert.equal(urls.length, 1)
  assert.equal(await pollLog(client, ALL, TOP, signal(), send), null)
  assert.deepEqual(names(data()), ["new", "a"])
  assert.deepEqual(urls, ["GET /api/queries?limit=100", "GET /api/queries?limit=100"])
  stop()
})

test("the poll further down counts the new rows, and the rows stay", async () => {
  const { urls, send } = server(page({}, row(NOW, "a")), page({ after: "a2" }, row(NOW + 2, "n"), row(NOW + 1, "m")))
  const { client, stop, data } = watch(send)
  await pause()
  const before = data()?.rows
  assert.equal(await pollLog(client, ALL, DOWN, signal(), send), null)
  assert.equal(urls[1], "GET /api/queries?limit=100&after=a1")
  assert.equal(data()?.rows, before)
  assert.deepEqual(data()?.fresh, { after: "a2", count: 2, more: false })
  stop()
})

test("a full count stops the next read until the newest page reads again", async () => {
  const full = Array.from({ length: 100 }, (_, index) => row(NOW + 100 - index, `n${index}`))
  const { urls, send } = server(page({}, row(NOW, "a")), page({ after: "a2", caught_up: false }, ...full))
  const { client, stop, data } = watch(send)
  await pause()
  await pollLog(client, ALL, { newest: false, atTop: true }, signal(), send)
  assert.deepEqual(data()?.fresh, { after: "a2", count: 100, more: true })
  await pollLog(client, ALL, DOWN, signal(), send)
  assert.equal(urls.length, 2)
  await readNewest(client, ALL)
  assert.deepEqual(data()?.fresh, { after: "a1", count: 0, more: false })
  stop()
})

// "Show the newest" reads the newest page while a count runs. The count no longer fits.
test("a count that answers after a new read of the newest page changes nothing", async () => {
  const count = heldAnswer()
  const { send } = server(page({}, row(NOW, "a")), count.held, page({ after: "a5" }, row(NOW + 2, "top")))
  const { client, stop, data } = watch(send)
  await pause()
  const polled = pollLog(client, ALL, DOWN, signal(), send)
  await pause()
  await readNewest(client, ALL)
  count.give(json({ rows: [row(NOW + 1, "n")], dropped_in_range: 0, after: "a2", caught_up: true, limit: 100 }))
  assert.equal(await polled, null)
  assert.deepEqual(names(data()), ["top"])
  assert.deepEqual(data()?.fresh, { after: "a5", count: 0, more: false })
  stop()
})

test("a failed count keeps the rows and gives its problem, and a stopped one gives nothing", async () => {
  const { send } = server(page({}, row(NOW, "a")), () => problem(503, { type: "/problems/no-log", title: "No log" }))
  const { client, stop, data } = watch(send)
  await pause()
  const failed = await pollLog(client, ALL, DOWN, signal(), send)
  assert.ok(failed !== null && failed !== "refused")
  assert.equal(failed.status, 503)
  const stopped = new AbortController()
  stopped.abort()
  assert.equal(await pollLog(client, ALL, DOWN, stopped.signal, send), null)
  assert.deepEqual(names(data()), ["a"])
  stop()
})

// A cursor that the server refuses, such as after a restore. The count reports it, and reads
// nothing more, so the panel can take the walk back to the newest page before the restart. The
// older page shows, so its query is enabled, as in the panel.
test("a refused cursor of a count gives refused, and reads nothing more", async () => {
  const refused = () => problem(400, { type: "/problems/bad-cursor", title: "The cursor cannot be read" })
  const { urls, send } = server(page({ before: "b1" }, row(NOW, "a")), page({}, row(NOW - 1, "b")), refused)
  const { client, stop } = watch(send)
  await pause()
  const older = watch(send, ALL, client, "b1")
  await pause()
  assert.equal(await pollLog(client, ALL, { newest: false, atTop: true }, signal(), send), "refused")
  await pause()
  assert.equal(urls.length, 3)
  assert.deepEqual(names(older.data()), ["b"])
  stop()
  older.stop()
})

// A-QL-001 and A-QL2-001. The page that shows gets a refused cursor, and its query stays enabled
// while the log restarts, as in the panel before its next render. The restart removes the pages
// with a cursor with no read, so the refused cursor is sent once. The newest page reads again,
// and the next "Older" sends its new before.
test("a restart reads the newest page again, and never sends the refused cursor again", async () => {
  const refused = () => problem(400, { type: "/problems/bad-cursor", title: "The cursor cannot be read" })
  const { urls, send } = server(page({ before: "b1" }, row(NOW, "a")), refused, page({ before: "b2" }, row(NOW, "a")))
  const newest = watch(send)
  const { client, data } = newest
  await pause()
  const older = watch(send, ALL, client, "b1")
  await pause()
  assert.equal(older.observer.getCurrentResult().error?.type, "/problems/bad-cursor")
  await restartLog(client, ALL)
  await pause()
  older.stop()
  assert.equal(data()?.before, "b2")
  assert.equal(client.getQueryData(pageKey(ALL, "b1")), undefined)
  const next = watch(send, ALL, client, "b2")
  await pause()
  assert.deepEqual(urls, [
    "GET /api/queries?limit=100",
    "GET /api/queries?limit=100&before=b1",
    "GET /api/queries?limit=100",
    "GET /api/queries?limit=100&before=b2",
  ])
  newest.stop()
  next.stop()
})

// A-QL-004. "Older" from the newest page while a poll reads it again: the read stops, so the
// newest page keeps the copy whose before the walk took.
test("leaving the newest page stops its read, and the page keeps the before of the walk", async () => {
  const late = heldAnswer()
  const { send } = server(page({ before: "b1" }, row(NOW, "a")), late.held)
  const { client, stop, data } = watch(send)
  await pause()
  const reading = readNewest(client, ALL)
  await pause()
  await leaveNewest(client, ALL)
  late.give(
    json({ rows: [row(NOW + 1, "new")], dropped_in_range: 0, before: "b9", after: "a2", caught_up: true, limit: 100 }),
  )
  await reading
  await pause()
  assert.equal(data()?.before, "b1")
  assert.deepEqual(names(data()), ["a"])
  stop()
})

test("a sort sends its sort and order, and the pages of each sort have their own keys", async () => {
  const slowest: LogFilters = { ...ALL, sort: "duration" }
  const { urls, send } = server(page({ before: "b1" }, row(NOW, "slow")), page({ after: "a2" }, row(NOW + 1, "n")))
  const { client, stop, data } = watch(send, slowest)
  await pause()
  assert.equal(await pollLog(client, slowest, TOP, signal(), send), null)
  assert.deepEqual(urls, [
    "GET /api/queries?limit=100&sort=duration&order=desc",
    "GET /api/queries?limit=100&sort=duration&order=desc&after=a1",
  ])
  assert.deepEqual(names(data()), ["slow"])
  assert.equal(data()?.fresh.count, 1)
  assert.notDeepEqual(pageKey(slowest, null), pageKey({ ...slowest, order: "asc" }, null))
  assert.notDeepEqual(pageKey(ALL, null), pageKey({ ...ALL, size: 250 }, null))
  stop()
})

// SPF is a name of the table that the server does not know, so the read
// sends its number, and the server gives the rows.
test("?type=SPF reads the rows of the type by its number", async () => {
  const spf = parseFilters(logSearch(parseSearch("range=all&type=SPF")))
  assert.equal(spf.type, "SPF")
  const { urls, send } = server(page({}, row(NOW, "spf")))
  const { stop, data } = watch(send, spf)
  await pause()
  assert.deepEqual(urls, ["GET /api/queries?qtype=99&limit=100"])
  assert.deepEqual(names(data()), ["spf"])
  stop()
})

test("a filter of the page goes with the page and its count, and the pages of each filter have their own keys", async () => {
  const named: LogFilters = { ...ALL, name: "ads", result: "failed" }
  const { urls, send } = server(page({ before: "b1" }, row(NOW, "x")), page({ after: "a2" }))
  const { client, stop } = watch(send, named)
  await pause()
  assert.equal(await pollLog(client, named, { newest: false, atTop: true }, signal(), send), null)
  assert.deepEqual(urls, [
    "GET /api/queries?name_contains=ads&failure=true&limit=100",
    "GET /api/queries?name_contains=ads&failure=true&limit=100&after=a1",
  ])
  assert.notDeepEqual(pageKey(named, null), pageKey(ALL, null))
  assert.notDeepEqual(pageKey(named, null), pageKey({ ...named, name: "ad" }, null))
  assert.notDeepEqual(pageKey(ALL, null), pageKey({ ...ALL, type: "A" }, null))
  stop()
})

// NC-P-002. name_contains uses no index, so a count can read its rows and find none. Its answer
// still moves `after`, and the next count starts there. So a matching row counts once.
test("a count of a part of a name moves after past the rows that miss, and counts a match once", async () => {
  const ads: LogFilters = { ...ALL, name: "ads" }
  const { urls, send } = server(
    page({}, row(NOW, "ads.example.")),
    page({ after: "a2", caught_up: false }),
    page({ after: "a3" }, row(NOW + 2, "myads.example.")),
    page({ after: "a3" }),
  )
  const { client, stop, data } = watch(send, ads)
  await pause()
  for (let poll = 0; poll < 3; poll += 1) assert.equal(await pollLog(client, ads, DOWN, signal(), send), null)
  assert.deepEqual(urls, [
    "GET /api/queries?name_contains=ads&limit=100",
    "GET /api/queries?name_contains=ads&limit=100&after=a1",
    "GET /api/queries?name_contains=ads&limit=100&after=a2",
    "GET /api/queries?name_contains=ads&limit=100&after=a3",
  ])
  assert.deepEqual(data()?.fresh, { after: "a3", count: 1, more: false })
  assert.deepEqual(names(data()), ["ads.example."])
  stop()
})

// NC-P-002. A new part of the name is a new key, so a new walk with its own newest page. A count
// of the old part that ends late fills only the page of the old part.
test("a new part of the name reads its own newest page, and a late count of the old part stays out", async () => {
  const ads: LogFilters = { ...ALL, name: "ads" }
  const ad: LogFilters = { ...ALL, name: "ad" }
  const late = heldAnswer()
  const { urls, send } = server(page({}, row(NOW, "ads.example.")), late.held, page({}, row(NOW, "ad.example.")))
  const old = watch(send, ads)
  await pause()
  const counting = pollLog(old.client, ads, DOWN, signal(), send)
  await pause()
  old.stop()
  const fresh = watch(send, ad, old.client)
  await pause()
  late.give(
    json({ rows: [row(NOW + 1, "ads.example.")], dropped_in_range: 0, after: "a2", caught_up: true, limit: 100 }),
  )
  assert.equal(await counting, null)
  assert.deepEqual(urls, [
    "GET /api/queries?name_contains=ads&limit=100",
    "GET /api/queries?name_contains=ads&limit=100&after=a1",
    "GET /api/queries?name_contains=ad&limit=100",
  ])
  assert.deepEqual(fresh.data()?.fresh, { after: "a1", count: 0, more: false })
  assert.deepEqual(names(fresh.data()), ["ad.example."])
  fresh.stop()
})

// Decision 633 and task 22 of server 11.04: two reads that can pass over many rows run at once,
// and a third waits a second for a place, then gets 429 busy with Retry-After: 1. Such a read has a
// filter other than the device alone, a sort by duration, a before, or a count with a filter or a
// range. The page reads once more after that second.
const busy = () => problem(429, { type: "/problems/busy", title: "Busy" })
const guardBusy = () => problem(429, { type: "/problems/too-many-in-flight", title: "Too many attempts at once" })

async function until(check: () => boolean, deadline = 3000): Promise<void> {
  const end = Date.now() + deadline
  while (!check()) {
    if (Date.now() > end) assert.fail("the check did not hold before the deadline")
    await pause()
  }
}

test("the first busy reads the page once more after one second", async () => {
  const ads: LogFilters = { ...ALL, name: "ads" }
  const { urls, send } = server(busy, page({}, row(NOW, "ads.example.")))
  const { observer, stop } = watch(send, ads)
  await new Promise((resolve) => setTimeout(resolve, 500))
  assert.equal(urls.length, 1)
  await until(() => observer.getCurrentResult().data !== undefined)
  assert.equal(urls.length, 2)
  assert.deepEqual(names(observer.getCurrentResult().data), ["ads.example."])
  stop()
})

test("a second busy gives the problem, and a 429 of the guard gives it at once", async () => {
  const ads: LogFilters = { ...ALL, name: "ads" }
  const twice = server(busy, busy)
  const refused = watch(twice.send, ads)
  await until(() => refused.observer.getCurrentResult().error !== null)
  assert.equal(twice.urls.length, 2)
  assert.equal(refused.observer.getCurrentResult().error?.type, "/problems/busy")
  refused.stop()
  const guard = server(guardBusy)
  const guarded = watch(guard.send, ads)
  await until(() => guarded.observer.getCurrentResult().error !== null)
  await new Promise((resolve) => setTimeout(resolve, 1200))
  assert.equal(guard.urls.length, 1)
  guarded.stop()
})

// RL-A-002. A filter that is not a part of a name takes a place too, so its first busy reads once
// more after a second as well.
test("the first busy of a page of a type reads that page once more after one second", async () => {
  const typed: LogFilters = { ...ALL, type: "AAAA" }
  const { urls, send } = server(busy, page({}, row(NOW, "v6.example.")))
  const { observer, stop } = watch(send, typed)
  await new Promise((resolve) => setTimeout(resolve, 500))
  assert.equal(urls.length, 1)
  await until(() => observer.getCurrentResult().data !== undefined)
  assert.deepEqual(urls, ["GET /api/queries?qtype=28&limit=100", "GET /api/queries?qtype=28&limit=100"])
  assert.deepEqual(names(observer.getCurrentResult().data), ["v6.example."])
  stop()
})

// RL-A-002. Every older page takes a place, with no filter too. Its first busy reads it once more,
// and a second one gives the problem of that page. afterProblem in paging.test.ts holds that a
// busy keeps the walk.
test("an older page reads once more after a busy, and a second busy gives the problem of that page", async () => {
  const { urls, send } = server(
    page({ before: "b1" }, row(NOW, "a")),
    busy,
    page({ before: "b2" }, row(NOW - 1, "b")),
    busy,
    busy,
  )
  const newest = watch(send)
  await pause()
  const older = watch(send, ALL, newest.client, "b1")
  await until(() => older.observer.getCurrentResult().data !== undefined)
  assert.deepEqual(names(older.data()), ["b"])
  const oldest = watch(send, ALL, newest.client, "b2")
  await until(() => oldest.observer.getCurrentResult().error !== null)
  assert.equal(oldest.observer.getCurrentResult().error?.type, "/problems/busy")
  assert.deepEqual(urls, [
    "GET /api/queries?limit=100",
    "GET /api/queries?limit=100&before=b1",
    "GET /api/queries?limit=100&before=b1",
    "GET /api/queries?limit=100&before=b2",
    "GET /api/queries?limit=100&before=b2",
  ])
  newest.stop()
  older.stop()
  oldest.stop()
})

// RL-A-002. A count with a range or a filter takes a place. A busy count gives its problem at once,
// with no second try, and the rows and the count stay. The next poll counts from the same after.
test("a busy count gives its problem, keeps the count, and the next poll counts again from the same after", async () => {
  const day: LogFilters = { ...ALL, range: "24h" }
  const { urls, send } = server(page({}, row(NOW, "a")), busy, page({ after: "a2" }, row(NOW + 1, "n")))
  const { client, stop, data } = watch(send, day)
  await pause()
  const before = data()
  const failed = await pollLog(client, day, DOWN, signal(), send)
  assert.ok(failed !== null && failed !== "refused")
  assert.equal(failed.type, "/problems/busy")
  assert.equal(urls.length, 2)
  assert.equal(data(), before)
  assert.equal(await pollLog(client, day, DOWN, signal(), send), null)
  assert.match(urls[1] ?? "", /^GET \/api\/queries\?from=\d+&limit=100&after=a1$/)
  assert.match(urls[2] ?? "", /^GET \/api\/queries\?from=\d+&limit=100&after=a1$/)
  assert.deepEqual(data()?.fresh, { after: "a2", count: 1, more: false })
  stop()
})

test("busy gets the words of the page, and every other problem shows as it comes", () => {
  const t = (key: string) => `<${key}>`
  const busy = { type: "/problems/busy", title: "Busy", status: 429, detail: "This read got no place within 1 second" }
  assert.deepEqual(shownProblem(busy, t), { ...busy, title: "<queries.busy>", detail: undefined })
  const guard = { type: "/problems/too-many-in-flight", title: "Too many", status: 429 }
  assert.equal(shownProblem(guard, t), guard)
  const other = { type: "/problems/busy", title: "Busy", status: 503 }
  assert.equal(shownProblem(other, t), other)
})

test("a clear reads the newest page again, and a refusal or an old session reads nothing", async () => {
  session.set(OPERATOR)
  const cleared = () => json({ column: "name", rows: 2, still_carried: 0 })
  const refused = () => problem(403, { type: "/problems/forbidden", title: "No" })
  const late = heldAnswer()
  const { urls, send } = server(page({}, row(NOW, "a")), cleared, page({}), refused, late.held)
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
  const last = clear.mutate({ column: "name", purge: false })
  await pause()
  session.set(OPERATOR)
  late.give(cleared())
  await last
  await pause()
  assert.deepEqual(answered, [true, false, true])
  assert.equal(urls.filter((url) => url.startsWith("GET")).length, 2)
  stop()
})

// The device field offers the busiest devices of the range of the log. Its key is its own, so the
// top list of the overview, whose ranges have the same names, never shares an entry with it.
test("the offered devices read the ten busiest devices of the range of the log, under their own key", async () => {
  const { calls, send } = stubFetch(() =>
    json({
      ranks: [
        { key: "192.0.2.7", queries: 9, blocked: 0 },
        { key: "other", queries: 3, blocked: 0 },
      ],
    }),
  )
  const query = offeredQuery("24h", send, () => NOW)
  assert.deepEqual(query.queryKey, ["stats", "top", "devices", "log", "24h"])
  assert.deepEqual(await makeQueryClient().query(query), ["192.0.2.7"])
  const url = new URL(calls[0]?.url ?? "", "http://console")
  assert.equal(url.pathname, "/api/stats/top")
  assert.equal(url.searchParams.get("kind"), "clients")
  assert.equal(url.searchParams.get("limit"), "10")
  assert.equal(url.searchParams.get("to"), String(NOW))
  assert.equal(Number(url.searchParams.get("from")) <= NOW - 24 * 3_600_000, true)
})

test("a failed read of the offered devices throws its problem, and the field offers none", async () => {
  const { send } = stubFetch(() => problem(500, { type: "about:blank", title: "Down" }))
  await assert.rejects(makeQueryClient().query(offeredQuery("1h", send, () => NOW)), (error: { status: number }) => {
    return error.status === 500
  })
})

// The overview and the query log both read the busiest devices of "24h". On one cache they keep
// two entries, each of its own shape.
test("the offered devices and the top list of the overview keep two entries for one range", async () => {
  const { send } = stubFetch(() => json({ ranks: [{ key: "192.0.2.7", queries: 9, blocked: 0 }] }))
  const client = makeQueryClient()
  const offered = await client.query({ ...offeredQuery("24h", send, () => NOW), gcTime: Infinity })
  const top = await client.query({ ...topQuery("devices", "24h", send), gcTime: Infinity })
  assert.deepEqual(offered, ["192.0.2.7"])
  assert.equal(Array.isArray(top), false)
  assert.equal(client.getQueryCache().findAll({ queryKey: ["stats", "top", "devices"] }).length, 2)
})

// A new range keeps the offer of the range before until its own read comes. A failed read of the
// new range offers none.
test("the offer of 1h stays while 24h reads, and a failed read of 24h offers none", async () => {
  const short = stubFetch(() => json({ ranks: [{ key: "192.0.2.1", queries: 2, blocked: 0 }] }))
  const client = makeQueryClient()
  const field = new QueryObserver(
    client,
    offeredQuery("1h", short.send, () => NOW),
  )
  const stop = field.subscribe(() => undefined)
  await pause()
  assert.deepEqual(field.getCurrentResult().data, ["192.0.2.1"])
  const held = heldFetch()
  field.setOptions(offeredQuery("24h", held.send, () => NOW))
  await held.nextCall()
  assert.deepEqual(field.getCurrentResult().data, ["192.0.2.1"])
  assert.equal(field.getCurrentResult().isPlaceholderData, true)
  held.answer(problem(500, { type: "about:blank", title: "Down" }))
  await pause()
  assert.equal(field.getCurrentResult().status, "error")
  assert.equal(field.getCurrentResult().data, undefined)
  stop()
})
