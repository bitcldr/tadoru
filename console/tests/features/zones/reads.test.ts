// 07-server-state.md, "Query keys": the reads of the Zones page and of the page of one zone.
import assert from "node:assert/strict"
import { test } from "node:test"

import { InfiniteQueryObserver, MutationObserver, QueryObserver } from "@tanstack/query-core"

import { recordsMoved } from "../../../features/zones/paging.ts"
import { PAGE_SIZES, pagePlace, pagerShows, placePhrase } from "../../../features/zones/record-pages.ts"
import {
  loadNextRecords,
  recordsChange,
  recordsQuery,
  recordsView,
  zoneQuery,
  zonesQuery,
} from "../../../features/zones/reads.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import type { RecordLine, ZoneRow } from "../../../lib/api/zones.ts"
import * as session from "../../../lib/session/store.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

const ROW = { id: "home", name: "home.arpa.", kind: "primary", state: "loaded" } as unknown as ZoneRow

test("the list reads under its key, with the time of the read", async () => {
  const { calls, send } = stubFetch(() => json([ROW]))
  const query = zonesQuery(send, () => 5)
  assert.deepEqual(query.queryKey, ["zones", "list"])
  assert.deepEqual(await makeQueryClient().query(query), { data: [ROW], at: 5 })
  assert.equal(calls[0]?.url, "/api/zones")
})

test("one zone reads under its key, with the tag and the time of the read", async () => {
  const { calls, send } = stubFetch(() => json(ROW, 200, { etag: '"7.a"' }))
  const query = zoneQuery("home", send, () => 9)
  assert.deepEqual(query.queryKey, ["zones", "one", "home"])
  assert.deepEqual(await makeQueryClient().query(query), { data: ROW, at: 9, etag: '"7.a"' })
  assert.equal(calls[0]?.url, "/api/zones/home")
})

test("a zone that is gone throws its problem, so the page can say so", async () => {
  const { send } = stubFetch(() => problem(404, { type: "/problems/zone-not-found", title: "Gone" }))
  await assert.rejects(makeQueryClient().query(zoneQuery("home", send)), (error: { status: number }) => {
    return error.status === 404
  })
})

// A server that answers each call with the next answer of its list, and keeps each call. A call
// past the end of the list reads an empty last page.
function server(...answers: (() => Response)[]) {
  const empty = () => json({ records: [], version: "v9", zone: "home" })
  const { calls, send } = stubFetch(() => (answers.shift() ?? empty)())
  return { lines: () => calls.map((call) => `${call.init.method} ${call.url}`), send }
}

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))
const line = (name: string) => ({ name, type: "A", ttl: 300, data: "192.0.2.1" }) as unknown as RecordLine

test("the records read page by page, with from and version, and keep the tag of the first page", async () => {
  const { lines, send } = server(
    () => json({ records: [line("a")], next: 1, version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    () => json({ records: [line("b")], version: "v1", zone: "home" }),
  )
  const records = new InfiniteQueryObserver(makeQueryClient(), recordsQuery("home", send))
  const stop = records.subscribe(() => undefined)
  await pause()
  assert.deepEqual(recordsQuery("home", send).queryKey, ["zones", "records", "home"])
  assert.equal(records.getCurrentResult().hasNextPage, true)
  await records.fetchNextPage()
  const pages = records.getCurrentResult().data?.pages ?? []
  assert.equal(records.getCurrentResult().hasNextPage, false)
  assert.deepEqual(lines(), ["GET /api/zones/home/records", "GET /api/zones/home/records?from=1&version=v1"])
  assert.equal(pages[0]?.etag, '"v1"')
  assert.deepEqual(
    pages.flatMap((page) => page.page.records),
    [line("a"), line("b")],
  )
  stop()
})

test("the view of the records: each line, the size of the last page, the tag, and more only before the end", async () => {
  const { records, stop } = await zonePage()
  const view = recordsView(records.getCurrentResult().data)
  assert.deepEqual(view, { records: [line("a"), line("b")], more: false, pageSize: 1, etag: '"v1"' })
  const first = {
    pages: [records.getCurrentResult().data?.pages[0]].filter((page) => page !== undefined),
    pageParams: [{}],
  }
  assert.equal(recordsView(first).more, true)
  assert.deepEqual(recordsView(undefined), { records: [], more: false, pageSize: 0, etag: undefined })
  stop()
})

test("a next page that gets a 409 reads the records again from the first page alone, with the line of the move", async () => {
  const { lines, send } = server(
    () => json({ records: [line("a")], next: 1, version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    () => problem(409, { type: "/problems/version-moved", title: "Moved" }),
    () => json({ records: [line("c")], version: "v2", zone: "home" }, 200, { etag: '"v2"' }),
  )
  const client = makeQueryClient()
  const records = new InfiniteQueryObserver(client, recordsQuery("home", send))
  const stop = records.subscribe(() => undefined)
  await pause()
  const notice = await loadNextRecords(client, "home", () => records.fetchNextPage({ cancelRefetch: false }))
  await pause()
  assert.deepEqual(notice, { key: "zones.recordsMoved", values: {} })
  assert.deepEqual(lines(), [
    "GET /api/zones/home/records",
    "GET /api/zones/home/records?from=1&version=v1",
    "GET /api/zones/home/records",
  ])
  assert.deepEqual(recordsView(records.getCurrentResult().data).records, [line("c")])
  stop()
})

test("a next page that fails in another way keeps the lines, and gives no line of a move", async () => {
  const { send } = server(
    () => json({ records: [line("a")], next: 1, version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    () => problem(500, { type: "about:blank", title: "Internal" }),
  )
  const client = makeQueryClient()
  const records = new InfiniteQueryObserver(client, recordsQuery("home", send))
  const stop = records.subscribe(() => undefined)
  await pause()
  assert.equal(await loadNextRecords(client, "home", () => records.fetchNextPage({ cancelRefetch: false })), null)
  assert.deepEqual(recordsView(records.getCurrentResult().data).records, [line("a")])
  stop()
})

test("a 409 of a page says that the records moved, and another problem does not", () => {
  assert.equal(recordsMoved({ type: "/problems/version-moved", title: "Moved", status: 409 }), true)
  assert.equal(recordsMoved({ type: "about:blank", title: "Internal", status: 500 }), false)
  assert.equal(recordsMoved(null), false)
})

const ADMIN = { identity: { id: "1", user: "ada", role: "admin" as const }, csrf: "token-1" }

// The page of a zone: the zone, and two pages of its records, watched and read once.
async function zonePage(...answers: (() => Response)[]) {
  session.set(ADMIN)
  const { lines, send } = server(
    () => json(ROW, 200, { etag: '"7.a"' }),
    () => json({ records: [line("a")], next: 1, version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    () => json({ records: [line("b")], version: "v1", zone: "home" }),
    ...answers,
  )
  const client = makeQueryClient()
  const records = new InfiniteQueryObserver(client, recordsQuery("home", send))
  const stops = [
    new QueryObserver(client, zoneQuery("home", send)).subscribe(() => undefined),
    records.subscribe(() => undefined),
  ]
  await pause()
  await records.fetchNextPage()
  return { client, send, lines, records, stop: () => stops.forEach((end) => end()) }
}

const SAVE = { body: { add: [] }, etag: '"v1"', key: "key-1" } as never

test("a save that asks for a read reads the zone and the first page of the records again, after the page settles", async () => {
  const { client, send, lines, stop } = await zonePage(() => json({ revision: 8, command: "c" }))
  const settled: string[] = []
  const change = new MutationObserver(client, recordsChange("home", send))
  await change.mutate({
    ...(SAVE as object),
    settle: (outcome: { kind: string }) => {
      settled.push(`${outcome.kind}, read ${client.isFetching()}`)
      return true
    },
  } as never)
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  // The records read again from the first page alone: no page with `from` after the save.
  assert.deepEqual(lines().slice(3).sort(), [
    "GET /api/zones/home",
    "GET /api/zones/home/records",
    "POST /api/zones/home/records",
  ])
  stop()
})

test("a save that asks for no read reads nothing, and so does one after the end of the session", async () => {
  for (const ends of [false, true]) {
    const { client, send, lines, stop } = await zonePage(() => json({ revision: 8, command: "c" }))
    const change = new MutationObserver(client, recordsChange("home", send))
    await change.mutate({
      ...(SAVE as object),
      settle: () => {
        if (ends) {
          session.clear()
          session.set(ADMIN)
        }
        return ends
      },
    } as never)
    await pause()
    assert.deepEqual(lines().slice(3), ["POST /api/zones/home/records"])
    stop()
    session.clear()
  }
})

// The inputs of the pager and of its place line, from the view of a read, at each page size.
test("the pager and the place line follow more of the view, at each page size", () => {
  const read = (count: number, next?: number) => ({
    page: { records: Array.from({ length: count }, (_, n) => line(`r${n}`)), next, version: "v1", zone: "home" },
    etag: '"v1"',
  })
  for (const size of PAGE_SIZES) {
    const done = recordsView({ pages: [read(20, 20), read(10)] })
    const waits = recordsView({ pages: [read(20, 20)] })
    const few = recordsView({ pages: [read(5)] })
    assert.deepEqual([done.more, waits.more, few.more], [false, true, false], `size ${size}`)
    assert.equal(pagerShows(done.records.length, done.more), true)
    assert.equal(pagerShows(few.records.length, few.more), false)
    assert.equal(pagerShows(recordsView({ pages: [read(5, 5)] }).records.length, true), true)
    const place = (view: typeof done) => placePhrase(pagePlace(0, view.records.length, size), view.more)
    assert.equal(place(done).key, "zones.pages.place")
    assert.equal(place(waits).key, "zones.pages.placeMore")
    assert.deepEqual(place(done).values, { first: 1, last: Math.min(size, 30), total: 30 })
  }
})

test("a reset while a next page reads drops that page when it answers late", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => {
    release = () => resolve(json({ records: [line("late")], version: "v1", zone: "home" }))
  })
  const { send } = server(
    () => json({ records: [line("a")], next: 1, version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    () => held as unknown as Response,
    () => json({ records: [line("new")], version: "v2", zone: "home" }, 200, { etag: '"v2"' }),
  )
  const client = makeQueryClient()
  const records = new InfiniteQueryObserver(client, recordsQuery("home", send))
  const stop = records.subscribe(() => undefined)
  await pause()
  void records.fetchNextPage()
  await pause()
  await client.resetQueries({ queryKey: ["zones", "records", "home"], exact: true })
  release()
  await pause()
  assert.deepEqual(recordsView(records.getCurrentResult().data).records, [line("new")])
  stop()
})
