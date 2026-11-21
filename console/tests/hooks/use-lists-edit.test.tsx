// useListsEdit of hooks/use-lists-edit.ts, on the two lists of clients.toml, as the devices page
// runs it. The steps are the pure functions of lib/drafts/lists-draft.ts, with their own tests.
// These tests hold what the hook adds: the read that lands on the draft, the edits, the pick of a
// conflict, and the save with its read after. The server is a stub of fetch behind the API client.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, renderHook, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { DEVICE_LISTS } from "@/features/devices/view"
import { useListsEdit } from "@/hooks/use-lists-edit"
import { makeQueryClient } from "@/lib/api/query-client"
import type { Entry } from "@/lib/drafts/list-changes"
import { type ListsState, rowsOf, waitingLists } from "@/lib/drafts/lists-draft"
import { CLIENTS_LISTS } from "@/lib/drafts/lists-save"

import { type Call, headersOf, json, problem, serverTag, stubFetch } from "../helpers.ts"

// The leave guard of contexts/unsaved.tsx sits on the router. The tests keep the counts that the
// hook gives it.
const unsaved = vi.hoisted(() => ({ counts: [] as number[] }))
vi.mock("@/contexts/unsaved", () => ({ useUnsaved: (count: number) => unsaved.counts.push(count) }))

const LAPTOP: Entry = { name: "laptop", addresses: ["192.0.2.10"] }
const PHONE: Entry = { name: "phone", addresses: ["192.0.2.20"] }
const TV: Entry = { name: "tv", addresses: ["192.0.2.30"] }
const KIDS: Entry = { name: "kids" }

type Lists = { client: Entry[]; group: Entry[] }

// clients.toml as the server holds it. GET /api/clients gives its lists with the tag of its
// revision. PATCH /api/clients gives `patch` where a test sets one, and else saves the body. Each
// answer holds the state of the server at its call. `hold` holds the answers of the next calls of
// a method, and gives the function that lets them go.
function playServer(start: Lists, revision = 3) {
  const gates: Record<string, Promise<void> | undefined> = {}
  const hold = (method: string) => {
    let open: () => void = () => undefined
    gates[method] = new Promise((resolve) => (open = resolve))
    return () => {
      gates[method] = undefined
      open()
    }
  }
  const server = { lists: start, revision, patch: null as (() => Response) | null, hold }
  const answer = (call: Call | undefined): Response => {
    const method = call?.init.method
    if (method === "GET" && call?.url === "/api/clients") {
      return json({ file: server.lists, groups: [] }, 200, { etag: serverTag(server.revision) })
    }
    if (method === "PATCH" && call?.url === "/api/clients") {
      if (server.patch) return server.patch()
      server.lists = { ...server.lists, ...(JSON.parse(String(call.init.body)) as Partial<Lists>) }
      server.revision += 1
      return json({ revision: server.revision })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  }
  const net = stubFetch(() => answer(net.calls.at(-1)))
  const send = async (input: RequestInfo | URL) => {
    const gate = gates[(input as Request).method]
    const response = await net.send(input)
    await gate
    return response
  }
  vi.stubGlobal("fetch", send)
  return { server, calls: net.calls }
}

function mount() {
  unsaved.counts.length = 0
  const client = makeQueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  return renderHook(() => useListsEdit(DEVICE_LISTS, "device", CLIENTS_LISTS), { wrapper })
}

type Edit = ReturnType<typeof useListsEdit>

// The page after its first read.
async function opened(lists: Lists) {
  const { server, calls } = playServer(lists)
  const { result } = mount()
  await waitFor(() => assert.equal(result.current.state.loaded, true))
  return { server, calls, edit: () => result.current }
}

const keyOf = (state: ListsState, list: string, name: string): string => {
  const row = rowsOf(state, list).find((one) => one.entry.name === name)
  assert.ok(row, `no row ${name} in ${list}`)
  return row.key
}
const marks = (state: ListsState, list: string) => rowsOf(state, list).map((row) => [row.entry.name, row.mark] as const)
const changes = (calls: Call[], method: string) => calls.filter((call) => call.init.method === method)
const show = () => ({ label: "Open", onClick: () => undefined })

async function readAgain(edit: () => Edit, calls: Call[]) {
  const before = changes(calls, "GET").length
  act(() => edit().readAgain())
  await waitFor(() => assert.equal(changes(calls, "GET").length, before + 1))
  await waitFor(() => assert.equal(edit().reading, false))
}

test("the first read lands on the draft, with its tag and no change", async () => {
  const { calls, edit } = await opened({ client: [LAPTOP, PHONE], group: [KIDS] })
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", null],
    ["phone", null],
  ])
  assert.deepEqual(marks(edit().state, "group"), [["kids", null]])
  assert.equal(edit().state.etag, serverTag(3))
  assert.equal(edit().count, 0)
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    ["GET /api/clients"],
  )
})

test("an add, an edit and a delete mark their rows and count, and an undo takes the delete back", async () => {
  const { edit } = await opened({ client: [LAPTOP, PHONE], group: [KIDS] })
  act(() => edit().add("client", TV))
  act(() => edit().edit("client", keyOf(edit().state, "client", "laptop"), { ...LAPTOP, group: "kids" }))
  act(() => edit().remove("client", keyOf(edit().state, "client", "phone")))
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", "changed"],
    ["phone", "removed"],
    ["tv", "new"],
  ])
  assert.equal(edit().count, 3)
  assert.equal(unsaved.counts.at(-1), 3, "the leave guard does not know the changes")
  act(() => edit().undo("client", keyOf(edit().state, "client", "phone")))
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", "changed"],
    ["phone", null],
    ["tv", "new"],
  ])
  assert.equal(edit().count, 2)
  assert.equal(unsaved.counts.at(-1), 2)
  act(() => edit().discard())
  assert.equal(edit().count, 0)
})

test("a read of a new revision with the same lists keeps a delete, and takes the new tag", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP, PHONE], group: [KIDS] })
  act(() => edit().remove("client", keyOf(edit().state, "client", "laptop")))
  server.revision = 5
  await readAgain(edit, calls)
  assert.deepEqual(waitingLists(edit().state), [])
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", "removed"],
    ["phone", null],
  ])
  assert.equal(edit().state.etag, serverTag(5))
  assert.equal(edit().count, 1)
})

// "Keep your list" keeps the list of the draft whole over the new read (ADR-042). So the entry that
// the new revision added shows as a removal too.
test("a read of other entries over a delete waits for a pick, and Keep your list keeps the delete", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP, PHONE], group: [KIDS] })
  act(() => edit().remove("client", keyOf(edit().state, "client", "laptop")))
  server.lists = { client: [LAPTOP, PHONE, TV], group: [KIDS] }
  server.revision = 5
  await readAgain(edit, calls)
  assert.deepEqual(waitingLists(edit().state), ["client"])
  assert.equal(edit().state.etag, serverTag(3), "the tag moved before the pick")
  act(() => edit().pick("client", "mine"))
  assert.deepEqual(waitingLists(edit().state), [])
  assert.equal(edit().state.etag, serverTag(5))
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", "removed"],
    ["phone", null],
    ["tv", "removed"],
  ])
  assert.equal(await act(() => edit().save(show)), true)
  const [patch] = changes(calls, "PATCH")
  assert.equal(headersOf(patch).get("if-match"), serverTag(5))
  assert.deepEqual(JSON.parse(String(patch?.init.body)), { client: [PHONE] })
})

test("Take the list of the new revision drops the edits of that list", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP, PHONE], group: [KIDS] })
  act(() => edit().remove("client", keyOf(edit().state, "client", "laptop")))
  server.lists = { client: [LAPTOP, PHONE, TV], group: [KIDS] }
  server.revision = 5
  await readAgain(edit, calls)
  act(() => edit().pick("client", "theirs"))
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", null],
    ["phone", null],
    ["tv", null],
  ])
  assert.equal(edit().count, 0)
  assert.equal(edit().state.etag, serverTag(5))
})

test("a save sends the changed list with the tag and a key, and the read after it shows no change", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP], group: [KIDS] })
  act(() => edit().add("client", PHONE))
  assert.equal(await act(() => edit().save(show)), true)
  const [patch] = changes(calls, "PATCH")
  assert.equal(headersOf(patch).get("if-match"), serverTag(3))
  assert.ok(headersOf(patch).get("idempotency-key"), "the save sends no key")
  assert.deepEqual(JSON.parse(String(patch?.init.body)), { client: [LAPTOP, PHONE] })
  // The save marks clients.toml stale, and the page reads it again.
  await waitFor(() => assert.equal(edit().state.etag, serverTag(4)))
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    ["GET /api/clients", "PATCH /api/clients", "GET /api/clients"],
  )
  assert.deepEqual(server.lists.client, [LAPTOP, PHONE])
  assert.equal(edit().count, 0)
  assert.equal(edit().state.revision, 4)
})

test("a save that meets a newer revision keeps the edits, and the next save sends the new tag", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP], group: [KIDS] })
  act(() => edit().add("client", PHONE))
  server.revision = 6
  server.patch = () => problem(409, { type: "/problems/stale-revision", title: "Stale revision" })
  assert.equal(await act(() => edit().save(show)), false)
  assert.equal(edit().state.stale, true)
  // The conflict marks the file stale, and the read of revision 6 lands under the edits.
  await waitFor(() => assert.equal(edit().state.etag, serverTag(6)))
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", null],
    ["phone", "new"],
  ])
  server.patch = null
  assert.equal(await act(() => edit().save(show)), true)
  const sent = changes(calls, "PATCH").map((call) => headersOf(call).get("if-match"))
  assert.deepEqual(sent, [serverTag(3), serverTag(6)])
})

// ADR-036.9: a read that started before a save never lands over the save.
test("a read that answers during a save does not swap the saved lists for the old ones", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP], group: [KIDS] })
  act(() => edit().add("client", PHONE))
  const openRead = server.hold("GET")
  act(() => edit().readAgain())
  await waitFor(() => assert.equal(changes(calls, "GET").length, 2))
  const openSave = server.hold("PATCH")
  let saved: Promise<boolean> = Promise.resolve(false)
  act(() => {
    saved = edit().save(show)
  })
  await waitFor(() => assert.equal(changes(calls, "PATCH").length, 1))
  // The read of revision 3 answers while the save runs, and the read after the save waits.
  openRead()
  const openAfter = server.hold("GET")
  await waitFor(() => assert.equal(edit().reading, false))
  openSave()
  assert.equal(await act(() => saved), true)
  await waitFor(() => assert.equal(changes(calls, "GET").length, 3))
  await act(async () => undefined)
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", null],
    ["phone", null],
  ])
  assert.equal(edit().state.revision, 4)
  assert.notEqual(edit().state.etag, serverTag(3), "the old read landed after the save")
  openAfter()
  await waitFor(() => assert.equal(edit().state.etag, serverTag(4)))
})

// ADR-036.9: a read that started before a pick drops its answer too.
test("a read that answers after a pick does not land over the pick", async () => {
  const { server, calls, edit } = await opened({ client: [LAPTOP, PHONE], group: [KIDS] })
  act(() => edit().remove("client", keyOf(edit().state, "client", "laptop")))
  server.lists = { client: [LAPTOP, PHONE, TV], group: [KIDS] }
  server.revision = 5
  await readAgain(edit, calls)
  server.lists = { client: [TV], group: [KIDS] }
  server.revision = 6
  const openRead = server.hold("GET")
  act(() => edit().readAgain())
  await waitFor(() => assert.equal(changes(calls, "GET").length, 3))
  act(() => edit().pick("client", "theirs"))
  openRead()
  await waitFor(() => assert.equal(edit().reading, false))
  assert.equal(edit().state.etag, serverTag(5), "the read of revision 6 landed over the pick")
  assert.deepEqual(waitingLists(edit().state), [])
  assert.deepEqual(marks(edit().state, "client"), [
    ["laptop", null],
    ["phone", null],
    ["tv", null],
  ])
})
