import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { settingsQuery } from "../../../lib/api/settings.ts"
import type { ListSpec } from "../../../lib/drafts/lists-draft.ts"
import { dropListsRead, type Landing, landsRead, listsOfRead } from "../../../lib/drafts/lists-read.ts"
import { CLIENTS_LISTS } from "../../../lib/drafts/lists-save.ts"
import * as session from "../../../lib/session/store.ts"
import { json } from "../../helpers.ts"

const OPERATOR = { identity: { id: "1", user: "ada", role: "operator" as const }, csrf: "token-1" }
const SOURCE: ListSpec = { name: "source", nameOf: (entry) => String(entry.id ?? ""), moves: true, id: "id" }
const PATTERN: ListSpec = { name: "pattern", nameOf: (entry) => String(entry.pattern ?? ""), moves: true }
const A = { id: "a", url: "https://a.example/l", path: null }
const B = { id: "b", url: "https://b.example/l", path: null }

afterEach(() => {
  session.clear()
})

const pause = (ms = 10) => new Promise((resolve) => setTimeout(resolve, ms))

test("listsOfRead gives each list of the specs, and an empty list for one the file does not hold", () => {
  const settings = { source: [A], allow: ["x.example"], refresh_hours: 24 }
  assert.deepEqual(listsOfRead([SOURCE, PATTERN], settings), { source: [A], pattern: [] })
})

// A server whose answers wait until the test lets each one go.
function heldServer() {
  const waiting: ((response: Response) => void)[] = []
  const send = (() => new Promise<Response>((resolve) => waiting.push(resolve))) as typeof fetch
  const answer = async (body: unknown, etag: string) => {
    while (waiting.length === 0) await pause(1)
    waiting.shift()?.(json(body, 200, { etag }))
    await pause()
  }
  return { send, answer, calls: () => waiting.length }
}

test("a read of blocking.toml that runs at a save or a pick drops its answer, and the next read lands", async () => {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const server = heldServer()
  const observer = new QueryObserver(client, settingsQuery("blocking", server.send))
  const stop = observer.subscribe(() => undefined)
  await server.answer({ source: [A] }, '"41.1"')
  const first = observer.getCurrentResult()
  assert.deepEqual(first.data?.settings, { source: [A] })

  void observer.refetch()
  await pause()
  dropListsRead(client, "blocking")
  await server.answer({ source: [B] }, '"42.1"')
  const dropped = observer.getCurrentResult()
  assert.deepEqual(dropped.data, first.data)
  assert.equal(dropped.dataUpdatedAt, first.dataUpdatedAt)
  assert.equal(dropped.isFetching, false)

  void observer.refetch()
  await server.answer({ source: [B] }, '"42.1"')
  assert.deepEqual(observer.getCurrentResult().data, { settings: { source: [B] }, etag: '"42.1"' })
  stop()
})

// The page of the hook: an observer of the query of blocking.toml, and the state of the landing.
async function page(client = makeQueryClient(), server = heldServer()) {
  session.set(OPERATOR)
  const observer = new QueryObserver(client, settingsQuery("blocking", server.send))
  const stop = observer.subscribe(() => undefined)
  const landing: Landing = { landed: 0, droppedAt: 0, saving: false }
  // Runs the effect of the hook: lands the answer of the query where landsRead says so.
  const land = () => {
    const result = observer.getCurrentResult()
    if (!landsRead(landing, result)) return false
    landing.landed = result.dataUpdatedAt
    return true
  }
  return { client, server, observer, stop, landing, land }
}

test("each answer lands once, and a new answer lands again", async () => {
  const { server, observer, stop, land } = await page()
  await server.answer({ source: [A] }, '"41.1"')
  assert.equal(land(), true)
  assert.equal(land(), false)
  void observer.refetch()
  await server.answer({ source: [A] }, '"41.1"')
  assert.equal(land(), true)
  stop()
})

test("an answer in the cache at a save or a pick never lands, even before its effect ran", async () => {
  const { client, server, observer, stop, landing, land } = await page()
  await server.answer({ source: [A] }, '"41.1"')
  land()
  void observer.refetch()
  await server.answer({ source: [B] }, '"42.1"')
  landing.droppedAt = dropListsRead(client, "blocking")
  assert.equal(land(), false)
  void observer.refetch()
  await server.answer({ source: [B] }, '"42.1"')
  assert.equal(land(), true)
  stop()
})

test("a read in flight at a save or a pick never lands", async () => {
  const { client, server, observer, stop, landing, land } = await page()
  await server.answer({ source: [A] }, '"41.1"')
  land()
  void observer.refetch()
  await pause()
  landing.droppedAt = dropListsRead(client, "blocking")
  await server.answer({ source: [B] }, '"42.1"')
  assert.equal(land(), false)
  stop()
})

test("an answer lands only after the save ends", async () => {
  const { server, observer, stop, landing, land } = await page()
  await server.answer({ source: [A] }, '"41.1"')
  land()
  landing.saving = true
  void observer.refetch()
  await server.answer({ source: [B] }, '"42.1"')
  assert.equal(land(), false)
  landing.saving = false
  assert.equal(land(), true)
  stop()
})

test("a page opened as another page leaves does not land the answer of the other page", async () => {
  const client = makeQueryClient()
  const server = heldServer()
  const before = await page(client, server)
  await server.answer({ source: [A] }, '"41.1"')
  assert.equal(before.land(), true)
  // The next page mounts in the same tick as the last one unmounts, so the cache still holds the read.
  const after = await page(client, server)
  before.stop()
  assert.deepEqual(after.observer.getCurrentResult().data?.settings, { source: [A] })
  assert.equal(after.land(), false)
  await server.answer({ source: [B] }, '"42.1"')
  assert.equal(after.land(), true)
  assert.deepEqual(after.observer.getCurrentResult().data?.settings, { source: [B] })
  after.stop()
})

test("dropListsRead with no read in flight changes nothing", async () => {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const server = heldServer()
  const observer = new QueryObserver(client, settingsQuery("blocking", server.send))
  const stop = observer.subscribe(() => undefined)
  await server.answer({ source: [A] }, '"41.1"')
  const before = observer.getCurrentResult()
  assert.equal(dropListsRead(client, "blocking"), before.dataUpdatedAt)
  assert.equal(observer.getCurrentResult().dataUpdatedAt, before.dataUpdatedAt)
  assert.deepEqual(observer.getCurrentResult().data, before.data)
  stop()
})

// The devices page drops the read of clients.toml, not that of blocking.toml.
test("a read of clients.toml in flight at a save never lands, and droppedAt is the time of the clients key", async () => {
  session.set(OPERATOR)
  const client = makeQueryClient()
  const server = heldServer()
  const observer = new QueryObserver(client, CLIENTS_LISTS.query(server.send))
  const stop = observer.subscribe(() => undefined)
  const policy = (name: string) => ({ clients: [], groups: [], file: { client: [{ name }] } })
  await server.answer(policy("laptop"), '"41.1"')
  const first = observer.getCurrentResult()
  const landing: Landing = { landed: first.dataUpdatedAt, droppedAt: 0, saving: false }

  void observer.refetch()
  await pause()
  landing.droppedAt = dropListsRead(client, "clients")
  assert.equal(landing.droppedAt, client.getQueryState(["settings", "clients"])?.dataUpdatedAt)
  assert.equal(landing.droppedAt, first.dataUpdatedAt)
  await server.answer(policy("kids-tablet"), '"42.1"')
  const held = observer.getCurrentResult()
  assert.equal(landsRead(landing, held), false)
  assert.deepEqual(held.data, first.data)
  stop()
})
