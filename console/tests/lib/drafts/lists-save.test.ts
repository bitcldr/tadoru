import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import { sourcesQuery } from "../../../lib/api/blocklists.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { settingsQuery } from "../../../lib/api/settings.ts"
import { type Entry, keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  afterListsSave,
  initialLists,
  listsCheckOf,
  type ListSpec,
  type ListsState,
  startListsCheck,
  startListsSave,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"
import { dropListsRead, type Landing, landsRead, listsOfRead } from "../../../lib/drafts/lists-read.ts"
import { BLOCKING_LISTS, CLIENTS_LISTS, type ListsFile, listsCheck, listsSave } from "../../../lib/drafts/lists-save.ts"
import type { SaveOutcome } from "../../../lib/drafts/save.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, problem, serverTag, stubFetch } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }
const SOURCE: ListSpec = { name: "source", nameOf: (entry) => String(entry.id ?? ""), moves: true, id: "id" }
const A = { id: "a", url: "https://a.example/l", path: null }
const BASE = { source: [A] }
const B = { id: "b", url: "https://b.example/l", path: null }
const BODY = { source: [A, B] }

afterEach(() => {
  session.clear()
})

const pause = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

// A server that answers each PATCH and check with the next answer of its list. A read of
// blocking.toml gives revision 41 first and 43 after, and a read of the sources an empty list.
function server(...answers: (() => Response | Promise<Response>)[]) {
  let reads = 0
  const { calls, send } = stubFetch((() => {
    const call = calls[calls.length - 1]
    if (call?.init.method === "GET" && call.url === "/api/blocking") {
      reads += 1
      return json(BASE, 200, { etag: serverTag(reads === 1 ? 41 : 43) })
    }
    if (call?.init.method === "GET") return json([])
    return (answers.shift() ?? (() => json({})))()
  }) as () => Response)
  const lines = () => calls.map((call) => `${call.init.method} ${call.url}`)
  return { calls, lines, send }
}

// The Blocklists page: the query of blocking.toml and the query of the sources, watched, and the
// save of the lists.
async function page(send: typeof fetch) {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const stops = [
    new QueryObserver(client, settingsQuery("blocking", send)).subscribe(() => undefined),
    new QueryObserver(client, sourcesQuery(send)).subscribe(() => undefined),
  ]
  await pause()
  const settled: string[] = []
  const save = new MutationObserver(client, listsSave(BLOCKING_LISTS, send))
  const settle = (outcome: { kind: string }) => settled.push(`${outcome.kind}, read ${client.isFetching()}`)
  const run = (signal?: AbortSignal) => save.mutate({ body: BODY, etag: serverTag(41), key: "key-1", settle, signal })
  const stop = () => stops.forEach((off) => off())
  return { client, stop, settled, save: run }
}

const READS = ["GET /api/blocking", "GET /api/blocking/sources"]

test("a saved save settles the lists first, then reads blocking.toml and the sources again", async () => {
  const { calls, lines, send } = server(() => json({ revision: 42, command: "c-1" }))
  const { settled, save, stop } = await page(send)
  await save()
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  assert.deepEqual(lines().slice(0, 3).sort(), [...READS, "PATCH /api/blocking"].sort())
  assert.deepEqual(lines().slice(3).sort(), READS)
  const patch = calls.find((call) => call.init.method === "PATCH")
  assert.equal(headersOf(patch).get("if-match"), serverTag(41))
  assert.equal(headersOf(patch).get("idempotency-key"), "key-1")
  assert.deepEqual(JSON.parse(String(patch?.init.body)), BODY)
  stop()
})

test("a save that meets a newer revision reads blocking.toml again alone, so the merge runs", async () => {
  const stale = () => problem(409, { type: "/problems/stale-revision", title: "Stale" })
  const { lines, send } = server(stale)
  const { settled, save, stop } = await page(send)
  await save()
  await pause()
  assert.deepEqual(settled, ["conflict, read 0"])
  assert.deepEqual(lines().slice(3), ["GET /api/blocking"])
  stop()
})

const UNREAD: [string, () => Response, AbortSignal | undefined][] = [
  [
    "refused",
    () => problem(422, { type: "/problems/invalid-setting", title: "Bad", setting: "source[1].url" }),
    undefined,
  ],
  [
    "unknown",
    () => {
      throw new TypeError("Failed to fetch")
    },
    undefined,
  ],
  ["failed", () => problem(500, { type: "about:blank", title: "Internal" }), undefined],
  ["aborted", () => json({ revision: 42, command: "c" }), AbortSignal.abort()],
]

for (const [kind, answer, signal] of UNREAD) {
  test(`a save that ends ${kind} settles the lists and reads nothing again`, async () => {
    const { lines, send } = server(answer, answer, answer)
    const { settled, save, stop } = await page(send)
    await save(signal)
    await pause()
    assert.deepEqual(settled, [`${kind}, read 0`])
    assert.deepEqual(
      lines()
        .filter((line) => line.startsWith("GET"))
        .sort(),
      READS,
    )
    stop()
  })
}

test("a save that answers after the end of the session settles, and reads nothing", async () => {
  let release: () => void = () => undefined
  const held = new Promise<Response>((resolve) => (release = () => resolve(json({ revision: 42, command: "c" }))))
  const { lines, send } = server(() => held)
  const { settled, save, stop } = await page(send)
  const saving = save()
  await pause()
  session.clear()
  session.set(OPERATOR)
  release()
  await saving
  await pause()
  assert.deepEqual(settled, ["saved, read 0"])
  assert.deepEqual(
    lines()
      .filter((line) => line.startsWith("GET"))
      .sort(),
    READS,
  )
  stop()
})

test("the dry run sends the body with the guard of the save, and reads nothing", async () => {
  const { calls, lines, send } = server(() => json({ revision: 41, changes: [] }))
  const { client, stop } = await page(send)
  const check = new MutationObserver(client, listsCheck(BLOCKING_LISTS, send))
  const result = await check.mutate({ body: BODY, guard: { ifMatch: serverTag(41), idempotencyKey: "k" } })
  await pause()
  assert.ok(result.ok)
  assert.deepEqual(lines().slice(2), ["POST /api/blocking/check"])
  assert.equal(headersOf(calls[2]).get("if-match"), serverTag(41))
  stop()
})

// The hook of the Blocklists page, as Node can run it: the draft of the sources, the query of
// blocking.toml and the save. Each notice of the query or of the save runs the landing of the hook,
// as its effect does, with `saving` as the save is pending.
async function hookOf(send: typeof fetch, file: ListsFile = BLOCKING_LISTS, spec = SOURCE, entry: Entry = B) {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const next = keyMaker("k")
  const query = new QueryObserver(client, file.query(send))
  const save = new MutationObserver(client, listsSave(file, send))
  const log: string[] = []
  let state: ListsState = initialLists([spec], file.file)
  const landing: Landing = { landed: 0, droppedAt: 0, saving: false }
  const land = () => {
    const result = query.getCurrentResult()
    const saving = save.getCurrentResult().isPending
    if (result.data === undefined || !landsRead({ ...landing, saving }, result)) return
    if (saving) log.push("landed while the save runs")
    landing.landed = result.dataUpdatedAt
    const before = state
    const lists = file.lists(result.data.settings)
    state = withListsRead(state, listsOfRead(state.specs, lists), result.data.etag, next).state
    log.push(`land ${result.data.etag} on stale ${before.stale}`)
  }
  const stops = [query.subscribe(land), save.subscribe(land)]
  await pause()
  const run = async () => {
    state = addEntry(state, spec.name, entry, next)
    const start = startListsSave(state)
    assert.ok(start)
    landing.droppedAt = dropListsRead(client, file.file)
    state = start.state
    const settle = (outcome: SaveOutcome) => {
      state = afterListsSave(start.state, start, outcome).state
      log.push(`settle ${outcome.kind}`)
    }
    await save.mutate({ body: start.body, etag: start.etag, key: start.key, settle })
    await pause()
  }
  return { log, run, state: () => state, stop: () => stops.forEach((off) => off()) }
}

test("the read after a saved save lands once, after the save settles, and never while it runs", async () => {
  const { send } = server(() => json({ revision: 42, command: "c-1" }))
  const hook = await hookOf(send)
  await hook.run()
  assert.deepEqual(hook.log, [
    `land ${serverTag(41)} on stale false`,
    "settle saved",
    `land ${serverTag(43)} on stale false`,
  ])
  assert.equal(hook.state().etag, serverTag(43))
  hook.stop()
})

test("after a 409, the new read lands on the draft that the save marked stale", async () => {
  const { send } = server(() => problem(409, { type: "/problems/stale-revision", title: "Stale" }))
  const hook = await hookOf(send)
  await hook.run()
  assert.deepEqual(hook.log, [
    `land ${serverTag(41)} on stale false`,
    "settle conflict",
    `land ${serverTag(43)} on stale true`,
  ])
  hook.stop()
})

// The devices page: the two lists of clients.toml, in `file` of GET /api/clients.
const LAPTOP = { name: "laptop", group: null, addresses: ["192.168.1.40"], subnets: null, arrived_on: null }
const TABLET = { name: "kids-tablet", group: "kids", addresses: ["192.168.1.20"], subnets: null, arrived_on: null }
const KIDS = { name: "kids", sources: "all", blocking: null, block: null, allow: null }
const CLIENT: ListSpec = { name: "client", nameOf: (entry) => String(entry.name ?? ""), moves: false }

// A server of clients.toml: a read gives revision 41 first and 43 after, and each PATCH and check
// takes the next answer of its list.
function clientsServer(...answers: (() => Response)[]) {
  let reads = 0
  const { calls, send } = stubFetch((() => {
    const call = calls[calls.length - 1]
    if (call?.init.method === "GET" && call.url === "/api/clients") {
      reads += 1
      const policy = { clients: [], groups: [], file: { client: [LAPTOP], group: [KIDS] } }
      return json(policy, 200, { etag: serverTag(reads === 1 ? 41 : 43) })
    }
    if (call?.init.method === "GET") return json({})
    return (answers.shift() ?? (() => json({})))()
  }) as () => Response)
  const lines = () => calls.map((call) => `${call.init.method} ${call.url}`)
  return { calls, lines, send }
}

test("the file of clients.toml reads under its key with the tag, and gives the lists of file", async () => {
  const { send } = clientsServer()
  const query = CLIENTS_LISTS.query(send)
  assert.deepEqual(query.queryKey, ["settings", "clients"])
  const read = await makeQueryClient().fetchQuery(query)
  assert.equal(read.etag, serverTag(41))
  assert.deepEqual(CLIENTS_LISTS.lists(read.settings), { client: [LAPTOP], group: [KIDS] })
  assert.equal(CLIENTS_LISTS.file, "clients")
})

test("the file of blocking.toml gives the lists of the settings, as the Blocklists and Rules pages read them", () => {
  assert.deepEqual(BLOCKING_LISTS.query().queryKey, settingsQuery("blocking").queryKey)
  assert.deepEqual(BLOCKING_LISTS.lists({ source: [A] }), { source: [A] })
  assert.equal(BLOCKING_LISTS.file, "blocking")
})

test("a saved save of clients.toml sends PATCH /api/clients, then reads clients.toml again alone", async () => {
  const { calls, lines, send } = clientsServer(() => json({ revision: 42, command: "c-1" }))
  const hook = await hookOf(send, CLIENTS_LISTS, CLIENT, TABLET)
  await hook.run()
  assert.deepEqual(lines(), ["GET /api/clients", "PATCH /api/clients", "GET /api/clients"])
  const patch = calls.find((call) => call.init.method === "PATCH")
  assert.equal(headersOf(patch).get("if-match"), serverTag(41))
  assert.deepEqual(JSON.parse(String(patch?.init.body)), { client: [LAPTOP, TABLET] })
  assert.deepEqual(hook.log, [
    `land ${serverTag(41)} on stale false`,
    "settle saved",
    `land ${serverTag(43)} on stale false`,
  ])
  hook.stop()
})

test("after a 409 of clients.toml, the new read lands on the draft that the save marked stale", async () => {
  const { lines, send } = clientsServer(() => problem(409, { type: "/problems/stale-revision", title: "Stale" }))
  const hook = await hookOf(send, CLIENTS_LISTS, CLIENT, TABLET)
  await hook.run()
  assert.deepEqual(lines(), ["GET /api/clients", "PATCH /api/clients", "GET /api/clients"])
  assert.deepEqual(hook.log, [
    `land ${serverTag(41)} on stale false`,
    "settle conflict",
    `land ${serverTag(43)} on stale true`,
  ])
  hook.stop()
})

test("a refusal of clients.toml at client[1].subnets marks the second sent device", async () => {
  const refusal = () =>
    problem(422, {
      type: "/problems/invalid-setting",
      title: "Bad",
      file: "clients.toml",
      setting: "client[1].subnets",
    })
  const { lines, send } = clientsServer(refusal)
  const hook = await hookOf(send, CLIENTS_LISTS, CLIENT, TABLET)
  await hook.run()
  assert.deepEqual(lines(), ["GET /api/clients", "PATCH /api/clients"])
  const sent = hook.state().lists.client?.list[1]
  assert.equal(hook.state().refusal?.key, sent?.key)
  assert.deepEqual(sent?.entry, TABLET)
  hook.stop()
})

test("the dry run of clients.toml sends POST /api/clients/check with the guard of the save", async () => {
  const { calls, lines, send } = clientsServer(() => json({ revision: 41, unchanged: false }))
  session.set(OPERATOR)
  const client = makeQueryClient()
  const check = new MutationObserver(client, listsCheck(CLIENTS_LISTS, send))
  const body = { group: [KIDS] }
  const result = await check.mutate({ body, guard: { ifMatch: serverTag(41), idempotencyKey: "k" } })
  assert.ok(result.ok)
  assert.deepEqual(lines(), ["POST /api/clients/check"])
  assert.equal(headersOf(calls[0]).get("if-match"), serverTag(41))
  assert.deepEqual(JSON.parse(String(calls[0]?.init.body)), body)
})

test("a refusal of the check at group.kids.sources gives the key of the group kids, and no field", async () => {
  const GROUP: ListSpec = { name: "group", nameOf: (entry) => String(entry.name ?? ""), moves: false }
  const read = { group: [KIDS] }
  let state = withListsRead(initialLists([GROUP], "clients"), read, serverTag(41), keyMaker("k")).state
  state = addEntry(state, "group", { ...KIDS, name: "guests" }, keyMaker("n"))
  const start = startListsCheck(state)
  assert.ok(start)
  const refusal = {
    type: "/problems/invalid-setting",
    title: "Bad",
    status: 422,
    file: "/srv/tadoru/config/clients.toml",
    setting: "group.kids.sources",
  }
  const answer = listsCheckOf(start, { ok: false, problem: refusal })
  assert.equal(answer.check?.kind, "refused")
  assert.equal(answer.check?.kind === "refused" ? answer.check.field : "none", null)
  assert.equal(answer.key, state.lists.group?.list[0]?.key)
})
