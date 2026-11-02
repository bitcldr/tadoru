import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { MutationObserver, QueryObserver } from "@tanstack/query-core"

import { sourcesQuery } from "../../../lib/api/blocklists.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { settingsQuery } from "../../../lib/api/settings.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  afterListsSave,
  initialLists,
  type ListSpec,
  type ListsState,
  startListsSave,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"
import { dropListsRead, type Landing, landsRead, listsOfRead } from "../../../lib/drafts/lists-read.ts"
import { listsCheck, listsSave } from "../../../lib/drafts/lists-save.ts"
import type { SaveOutcome } from "../../../lib/drafts/save.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, problem, serverTag, stubFetch } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }
const SOURCE: ListSpec = { name: "source", nameOf: (entry) => String(entry.id ?? ""), moves: true, id: "id" }
const A = { id: "a", url: "https://a.example/l", path: null }
const BASE = { source: [A] }
const BODY = { source: [A, { id: "b", url: "https://b.example/l", path: null }] }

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
  const save = new MutationObserver(client, listsSave(send))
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
  const check = new MutationObserver(client, listsCheck(send))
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
async function hookOf(send: typeof fetch) {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const next = keyMaker("k")
  const query = new QueryObserver(client, settingsQuery("blocking", send))
  const save = new MutationObserver(client, listsSave(send))
  const log: string[] = []
  let state: ListsState = initialLists([SOURCE])
  const landing: Landing = { landed: 0, droppedAt: 0, saving: false }
  const land = () => {
    const result = query.getCurrentResult()
    const saving = save.getCurrentResult().isPending
    if (result.data === undefined || !landsRead({ ...landing, saving }, result)) return
    if (saving) log.push("landed while the save runs")
    landing.landed = result.dataUpdatedAt
    const before = state
    state = withListsRead(state, listsOfRead(state.specs, result.data.settings), result.data.etag, next).state
    log.push(`land ${result.data.etag} on stale ${before.stale}`)
  }
  const stops = [query.subscribe(land), save.subscribe(land)]
  await pause()
  const run = async () => {
    state = addEntry(state, "source", { id: "b", url: "https://b.example/l", path: null }, next)
    const start = startListsSave(state)
    assert.ok(start)
    landing.droppedAt = dropListsRead(client)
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
