// The reads of the Zones page and of the page of one zone.
import assert from "node:assert/strict"
import { test } from "node:test"

import { InfiniteQueryObserver, MutationObserver, QueryObserver } from "@tanstack/query-core"

import { recordsMoved } from "../../../features/zones/records/paging.ts"
import { PAGE_SIZES, pagerShows, placePhrase } from "../../../features/zones/records/record-pages.ts"
import {
  askRemoval,
  changeOf,
  exportChange,
  loadNextRecords,
  readsAfter,
  recordsChange,
  recordsQuery,
  recordsView,
  resetsRecords,
  runZoneChange,
  zoneChange,
  zoneQuery,
} from "../../../features/zones/reads.ts"
import type { Change } from "../../../lib/api/keys.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { pagePlace } from "../../../lib/pages.ts"
import { withEdit } from "../../../features/zones/records/records-draft.ts"
import { initialRecords, startSave, withShownRead } from "../../../features/zones/records/records-save.ts"
import { type RecordLine, type ZoneRow, zonesQuery } from "../../../lib/api/zones.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

const ROW = { id: "home", name: "home.arpa.", kind: "primary", state: "loaded" } as unknown as ZoneRow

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

// The page of a zone reads the records itself. In one render, it gives the save the tag of the
// read that it shows and puts that read into the state (withShownRead). So a save right after a
// new first page sends the tag of that page, not the tag of the page before.
test("a save right after a new page of records sends the tag of that page in If-Match", async () => {
  session.set(ADMIN)
  const nas = { record: "nas.home.arpa. 300 IN A 192.168.1.20", off: false }
  const answers = [
    () => json({ records: [nas], version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    () => json({ records: [nas], version: "v2", zone: "home" }, 200, { etag: '"v2"' }),
    () => json({ revision: 8, command: "c" }),
  ]
  const { calls, send } = stubFetch(() => (answers.shift() ?? (() => problem(500, { type: "about:blank" })))())
  const client = makeQueryClient()
  const records = new InfiniteQueryObserver(client, recordsQuery("home", send))
  const stop = records.subscribe(() => undefined)
  // What one render of the page reads from the query: the tag, and the read of the draft.
  const shown = () => {
    const view = recordsView(records.getCurrentResult().data)
    return { etag: view.etag, read: { lines: view.records, complete: !view.more } }
  }
  await pause()
  const first = shown()
  const draft = withEdit(initialRecords().draft, { kind: "remove", line: nas.record })
  const before = withShownRead({ ...initialRecords(), draft }, first.read)
  assert.equal(before.read, first.read)
  // The same read again gives the same state, so the render that sets it ends.
  assert.equal(withShownRead(before, first.read), before)
  await client.resetQueries({ queryKey: ["zones", "records", "home"], exact: true })
  await pause()
  const next = shown()
  assert.equal(next.etag, '"v2"')
  const state = withShownRead(before, next.read)
  assert.equal(state.read, next.read)
  const start = startSave(state, next.etag)
  assert.ok(start)
  const { body, etag, key } = start.save
  await new MutationObserver(client, recordsChange("home", send)).mutate({ body, etag, key, settle: () => false })
  const post = calls.find((call) => call.init.method === "POST")
  assert.equal(post?.url, "/api/zones/home/records")
  assert.equal(headersOf(post).get("if-match"), '"v2"')
  stop()
  session.clear()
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

// The list, one zone and its records, watched and read once, on a server that answers each change
// with `answers` and each read again with an empty answer.
async function zoneWatched(...answers: (() => Response)[]) {
  session.set(ADMIN)
  const { lines, send } = server(
    () => json([ROW]),
    () => json(ROW, 200, { etag: '"7.a"' }),
    () => json({ records: [line("a")], version: "v1", zone: "home" }, 200, { etag: '"v1"' }),
    ...answers,
  )
  const client = makeQueryClient()
  const stops = [
    new QueryObserver(client, zonesQuery(send)).subscribe(() => undefined),
    new QueryObserver(client, zoneQuery("home", send)).subscribe(() => undefined),
    new InfiniteQueryObserver(client, recordsQuery("home", send)).subscribe(() => undefined),
  ]
  await pause()
  const after = () =>
    lines()
      .slice(3 + answers.length)
      .sort()
  return { client, after, stop: () => stops.forEach((end) => end()) }
}

const LIST = "GET /api/zones"
const ZONE = "GET /api/zones/home"
const RECORDS = "GET /api/zones/home/records"
const saved = { kind: "saved", answer: { revision: 8, command: "c" } } as const
const stale = { type: "/problems/stale-revision", title: "Stale", status: 409 }
const offline = { type: "console/network", title: "No answer", status: 0 }
const gone = {
  kind: "refused",
  problem: { type: "/problems/zone-not-found", title: "Gone", status: 404 },
  replay: false,
}

// Each action reads once what it changed: a turn or a freeze the zone and the list, a thaw or a
// replace the records too, an add or a removal the list alone. A zone that is gone, and a page
// that closed, read nothing.
const ACTIONS: [string, Change, SentOutcome<unknown>, string[]][] = [
  ["a turn", { kind: "zone", id: "home" }, saved, [LIST, ZONE]],
  ["a thaw", { kind: "zone-file", id: "home" }, saved, [LIST, ZONE, RECORDS]],
  ["a removal", { kind: "zone-list" }, saved, [LIST]],
  ["a refusal of a stale tag", { kind: "zone", id: "home" }, { kind: "conflict", problem: stale }, [LIST, ZONE]],
  ["a turn with no known outcome", { kind: "zone", id: "home" }, { kind: "unknown", problem: offline }, [LIST, ZONE]],
  ["a change of a zone that is gone", { kind: "zone", id: "home" }, gone as SentOutcome<unknown>, []],
  ["a removal from the list of a zone that is gone", { kind: "zone-list" }, gone as SentOutcome<unknown>, [LIST]],
  ["a change of a page that closed", { kind: "zone", id: "home" }, { kind: "aborted" }, []],
]

for (const [name, change, outcome, reads] of ACTIONS) {
  test(`${name} reads ${reads.length === 0 ? "nothing" : reads.join(", ")}`, async () => {
    const { client, after, stop } = await zoneWatched()
    const observer = new MutationObserver(client, zoneChange())
    assert.deepEqual(await observer.mutate({ change, send: async () => outcome }), outcome)
    await pause()
    assert.deepEqual(after(), reads)
    stop()
  })
}

test("a change that answers after the end of the session reads nothing", async () => {
  const { client, after, stop } = await zoneWatched()
  const observer = new MutationObserver(client, zoneChange())
  await observer.mutate({
    change: { kind: "zone", id: "home" },
    send: async () => {
      session.clear()
      session.set(ADMIN)
      return saved
    },
  })
  await pause()
  assert.deepEqual(after(), [])
  stop()
})

test("a change leaves the cache as soon as no page watches it", async () => {
  const { client, stop } = await zoneWatched()
  const observer = new MutationObserver(client, zoneChange())
  const watching = observer.subscribe(() => undefined)
  await observer.mutate({ change: { kind: "zone-list" }, send: async () => saved })
  watching()
  await pause()
  assert.equal(client.getMutationCache().getAll().length, 0)
  stop()
})

test("runZoneChange gives the outcome of the send, and aborted where the send never ran", async () => {
  const { client, stop } = await zoneWatched()
  const observer = new MutationObserver(client, zoneChange())
  const mutate = (variables: Parameters<typeof observer.mutate>[0]) => observer.mutate(variables)
  assert.deepEqual(await runZoneChange(mutate, { kind: "zone-list" }, async () => saved), saved)
  assert.deepEqual(
    await runZoneChange(
      async () => undefined,
      { kind: "zone-list" },
      async () => saved,
    ),
    { kind: "aborted" },
  )
  stop()
})

test("the download gives the text of the zone file and keeps nothing in the cache", async () => {
  const text = "home.arpa. 3600 IN SOA ns.home.arpa. hostmaster.home.arpa. 1 3600 900 1209600 300\n"
  const { calls, send } = stubFetch(() => new Response(text, { headers: { "content-type": "text/dns" } }))
  const client = makeQueryClient()
  const observer = new MutationObserver(client, exportChange("home", send))
  const result = await observer.mutate()
  assert.deepEqual(result, { ok: true, data: text, etag: undefined })
  assert.equal(calls[0]?.url, "/api/zones/home/export")
  observer.reset()
  await pause()
  assert.equal(client.getMutationCache().getAll().length, 0)
})

test("the change of each action: the page changes the zone, the list changes the list", () => {
  const zone = { kind: "zone", id: "home" }
  const file = { kind: "zone-file", id: "home" }
  const list = { kind: "zone-list" }
  assert.deepEqual(changeOf("add", "home", "list"), list)
  assert.deepEqual(changeOf("remove", "home", "list"), list)
  assert.deepEqual(changeOf("remove", "home", "page"), zone)
  for (const action of ["turnOff", "turnOn", "freeze"] as const)
    assert.deepEqual(changeOf(action, "home", "page"), zone)
  for (const action of ["thaw", "replace"] as const) assert.deepEqual(changeOf(action, "home", "page"), file)
})

test("a stale removal from the page of the zone reads the zone, so the next try sends the new tag", async () => {
  const { client, after, stop } = await zoneWatched()
  const observer = new MutationObserver(client, zoneChange())
  const outcome = { kind: "conflict", problem: stale } as const
  await observer.mutate({ change: changeOf("remove", "home", "page"), send: async () => outcome })
  await pause()
  assert.deepEqual(after(), [LIST, ZONE])
  stop()
})

test("only a thaw or a replace that reads again resets the records, and with them the line of a move", () => {
  const file = changeOf("thaw", "home", "page")
  assert.equal(resetsRecords(file, saved), true)
  assert.equal(resetsRecords(changeOf("replace", "home", "page"), { kind: "conflict", problem: stale }), true)
  assert.equal(resetsRecords(file, gone as SentOutcome<unknown>), false)
  assert.equal(resetsRecords(file, { kind: "aborted" }), false)
  assert.equal(resetsRecords(changeOf("turnOn", "home", "page"), saved), false)
})

test("a replace keeps no text of its file in the cache once the page takes its outcome", async () => {
  const { client, stop } = await zoneWatched()
  const observer = new MutationObserver(client, zoneChange())
  const watching = observer.subscribe(() => undefined)
  await runZoneChange(
    (variables) => observer.mutate(variables),
    changeOf("replace", "home", "page"),
    async () => saved,
    () => observer.reset(),
  )
  await pause()
  assert.equal(client.getMutationCache().getAll().length, 0)
  watching()
  stop()
})

// "Remove zone" on the list reads the zone for its tag through the query of one zone, before the
// question.
const ASK = { kind: "ask", tag: '"7.a"', members: 0, listed: false }

test("the removal reads the zone under its key for its tag at each ask, and asks", async () => {
  const { calls, send } = stubFetch(() => json(ROW, 200, { etag: '"7.a"' }))
  const client = makeQueryClient()
  assert.deepEqual(await askRemoval(client, "home", "home.arpa", undefined, send), ASK)
  assert.deepEqual(await askRemoval(client, "home", "home.arpa", undefined, send), ASK)
  assert.deepEqual(
    calls.map((call) => call.url),
    ["/api/zones/home", "/api/zones/home"],
  )
})

test("a zone that is gone before the question says so and reads the list again, and a failure toasts", async () => {
  const gone = stubFetch(() => problem(404, { type: "/problems/zone-not-found", title: "Gone" }))
  assert.deepEqual(await askRemoval(makeQueryClient(), "home", "home.arpa", undefined, gone.send), {
    kind: "toast",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: "home.arpa" } } },
    reload: true,
  })
  const down = stubFetch(() => problem(500, { type: "about:blank", title: "Down" }))
  const failed = await askRemoval(makeQueryClient(), "home", "home.arpa", undefined, down.send)
  assert.equal(failed?.kind === "toast" && failed.notice.kind, "failed")
  const untagged = stubFetch(() => json(ROW))
  const noTag = await askRemoval(makeQueryClient(), "home", "home.arpa", undefined, untagged.send)
  assert.equal(noTag?.kind === "toast" && noTag.notice.kind, "failed")
})

test("a page that closes while the zone reads stops the read and shows nothing", async () => {
  const { send, nextCall } = heldFetch()
  const controller = new AbortController()
  const asked = askRemoval(makeQueryClient(), "home", "home.arpa", controller.signal, send)
  const call = await nextCall()
  controller.abort()
  assert.equal(await asked, null)
  assert.equal(call.init.signal?.aborted, true)
})

// A cancel that is not the close of the page, such as the end of a session, also shows nothing, and
// is no problem to show.
test("a read of the zone that the cache cancels shows nothing", async () => {
  const { send, nextCall } = heldFetch()
  const client = makeQueryClient()
  const asked = askRemoval(client, "home", "home.arpa", undefined, send)
  await nextCall()
  await client.cancelQueries({ queryKey: ["zones", "one", "home"] })
  assert.equal(await asked, null)
})

test("readsAfter reads after a 404 for the list and for a member of a catalog zone, and never after a page that closed", () => {
  const gone: SentOutcome<unknown> = {
    kind: "failed",
    problem: { type: "/problems/not-found", title: "t", status: 404 },
  }
  const member: Change = { kind: "catalog-member", catalog: "cat", member: "a" }
  assert.equal(readsAfter(member, gone), true)
  assert.equal(readsAfter({ kind: "zone-list" }, gone), true)
  assert.equal(readsAfter({ kind: "zone", id: "a" }, gone), false)
  assert.equal(readsAfter(member, { kind: "aborted" }), false)
  assert.equal(readsAfter(member, { kind: "saved", answer: {} }), true)
})
