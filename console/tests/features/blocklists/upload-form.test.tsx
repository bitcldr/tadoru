// The upload of a list of features/blocklists/upload-form.tsx, rendered on the Blocklists page:
// "A file from this computer" of "Add a list" and "Upload a new version" of an uploaded row. The
// form waits for the draft, puts a refusal under its field with the focus on it, offers "Upload it
// anyway" after a 409 list-shrinks, and the page keeps the key of an upload with an unknown
// outcome after the drawer closes. The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Blocklists } from "@/features/blocklists/page"
import { keys } from "@/lib/api/keys"
import { makeQueryClient } from "@/lib/api/query-client"
import * as session from "@/lib/session/store"

import { type Call, english, headersOf, json, problem, serverTag } from "../../helpers.ts"
import { address, serve } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))
// The toasts of the upload, as their kind and their words. The tests mount no toaster.
const toasts = vi.hoisted(() => [] as [string, string][])
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  info: (message: string) => toasts.push(["info", message]),
  saved: (message: string) => toasts.push(["saved", message]),
}))

const SOURCES: Record<string, string>[] = [
  { id: "ads", url: "https://lists.example/ads.txt" },
  { id: "ours", path: "blocklists/ours.txt" },
]

type Server = { source: Record<string, string>[]; revision: number }

// blocking.toml as the server holds it, from SOURCES at revision 3, and the answers of the
// uploads in order. An answer can change the server, as another session does. `revisions` gives
// the rows of the newest page of the history. Each other call is 404.
function mount(
  uploads: ((server: Server) => Response)[] = [],
  revisions: () => unknown[] | Promise<unknown[]> = () => [],
  client = makeQueryClient(),
) {
  address.reset()
  toasts.length = 0
  const server: Server = { source: [...SOURCES], revision: 3 }
  const calls = serve(({ method, url }) => {
    if (method === "GET" && url === "/api/blocking") {
      const body = { source: server.source, block: [], allow: [], regex: [] }
      return json(body, 200, { etag: serverTag(server.revision) })
    }
    if (method === "GET" && url === "/api/blocking/sources") return json([])
    if (method === "GET" && url.startsWith("/api/revisions")) {
      // A test can hold the read of the history, so the answer is a promise of the stub.
      return Promise.resolve(revisions()).then((rows) => json(rows)) as unknown as Response
    }
    if (method === "PUT" && url.startsWith("/api/blocking/sources/")) {
      const answer = uploads.shift()
      if (answer) return answer(server)
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  render(
    <QueryClientProvider client={client}>
      <Blocklists />
    </QueryClientProvider>,
  )
  return calls
}

type User = ReturnType<typeof userEvent.setup>
const puts = (calls: Call[]) => calls.filter((call) => call.init.method === "PUT")
const word = (key: string, values: Record<string, string> = {}) =>
  String(english(key)).replace(/\{\{(\w+)\}\}/g, (_, name: string) => values[name] ?? "")

// "Add a list", then "A file from this computer" as the place of the list.
async function openUpload(user: User) {
  await user.click(await screen.findByRole("button", { name: "Add a list" }))
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByRole("combobox", { name: "Where the list is" }))
  await user.click(await screen.findByRole("option", { name: "A file from this computer" }))
  return drawer
}

// The name and the file of the form, then "Review and save".
async function review(user: User, drawer: HTMLElement, name: string | null, text: BlobPart[] = ["ads.example\n"]) {
  if (name !== null) await user.type(within(drawer).getByRole("textbox", { name: "Name" }), name)
  const input = drawer.querySelector<HTMLInputElement>("input[type=file]")
  assert.ok(input, "the form has no input of a file")
  await user.upload(input, new File(text, "mine.txt"))
  await user.click(within(drawer).getByRole("button", { name: "Review and save" }))
  await within(drawer).findByRole("button", { name: "Upload and save" })
}

test("a move to the place of an upload gives the focus to the box of the place", async () => {
  const user = userEvent.setup()
  mount()
  const drawer = await openUpload(user)
  // The box of the place is drawn again for the form of an upload, and the new one takes the focus.
  const place = within(drawer).getByRole("combobox", { name: "Where the list is" })
  await waitFor(() => assert.equal(document.activeElement === place, true, "the box of the place has the focus"))
  assert.equal(within(drawer).queryByRole("textbox", { name: "Web address" }) === null, true)
})

test("the help of a path names the upload only where the form offers one", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Add a list" }))
  let drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByRole("combobox", { name: "Where the list is" }))
  await user.click(await screen.findByRole("option", { name: "A file in the config root" }))
  assert.equal((drawer.textContent ?? "").includes(word("blocklists.dialog.help.pathUpload")), true, "add")
  // The form holds a change, so the first Escape arms Cancel, and the second discards.
  await user.keyboard("{Escape}")
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the form closed"))
  // The edit of a list offers no upload.
  await user.click(screen.getByRole("button", { name: "Actions of ads" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByRole("combobox", { name: "Where the list is" }))
  await user.click(await screen.findByRole("option", { name: "A file in the config root" }))
  const help = drawer.textContent ?? ""
  assert.equal(help.includes(word("blocklists.dialog.help.path")), true, "edit")
  assert.equal(help.includes(word("blocklists.dialog.help.pathUpload")), false, "edit")
})

test("the line of a wait comes first, and the review waits while the draft holds a change", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Actions of ads" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  const drawer = await openUpload(user)
  const wait = within(drawer).getByRole("status")
  const name = within(drawer).getByRole("textbox", { name: "Name" })
  assert.equal(Boolean(wait.compareDocumentPosition(name) & Node.DOCUMENT_POSITION_FOLLOWING), true, "before Name")
  assert.equal(within(drawer).getByRole("button", { name: "Review and save" }).hasAttribute("disabled"), true)
})

test("a refusal of the name moves under the field after Back, and the field takes the focus", async () => {
  const user = userEvent.setup()
  const notUploaded = { type: "/problems/source-not-uploaded", title: "The source is not uploaded", status: 409 }
  mount([() => problem(409, notUploaded)])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  const line = word("blocklists.upload.notUploaded", { id: "mine" })
  await within(drawer).findByText(line)
  await user.click(within(drawer).getByRole("button", { name: "Back" }))
  const field = await within(drawer).findByRole("textbox", { name: "Name" })
  await waitFor(() => assert.equal(document.activeElement === field, true, "the field of the name has the focus"))
  assert.equal(field.getAttribute("aria-invalid"), "true")
  assert.equal((drawer.textContent ?? "").includes(line), true)
})

test("a 409 list-shrinks gives Upload it anyway, which sends the file again with accept", async () => {
  const user = userEvent.setup()
  const checksum = "a".repeat(64)
  const shrinks = { type: "/problems/list-shrinks", title: "The list shrinks", status: 409, checksum }
  const calls = mount([() => problem(409, shrinks), () => json({ revision: 4, accepted: true })])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await user.click(await within(drawer).findByRole("button", { name: "Upload it anyway" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
  const [first, second] = puts(calls)
  assert.equal(first?.url, "/api/blocking/sources/mine/list?action=block")
  assert.equal(second?.url, `/api/blocking/sources/mine/list?action=block&accept=${checksum}`)
  assert.equal(second?.init.body, "ads.example\n")
  assert.notEqual(headersOf(second).get("idempotency-key"), headersOf(first).get("idempotency-key"))
})

test("a resend after Upload it anyway keeps its accept and its key", async () => {
  const user = userEvent.setup()
  const checksum = "b".repeat(64)
  const shrinks = { type: "/problems/list-shrinks", title: "The list shrinks", status: 409, checksum }
  const internal = { type: "/problems/internal", title: "The upload did not finish", status: 500, command: COMMAND }
  const calls = mount([() => problem(409, shrinks), () => problem(500, internal), () => json({ revision: 4 })])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await user.click(await within(drawer).findByRole("button", { name: "Upload it anyway" }))
  await within(drawer).findByText(word("blocklists.upload.unknown"))
  // Back and a new review of the same file take the accept of the pending upload.
  await user.click(within(drawer).getByRole("button", { name: "Back" }))
  await user.click(await within(drawer).findByRole("button", { name: "Review and save" }))
  await user.click(await within(drawer).findByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 3))
  const [, second, third] = puts(calls)
  assert.equal(third?.url, `/api/blocking/sources/mine/list?action=block&accept=${checksum}`)
  assert.equal(headersOf(third).get("idempotency-key"), headersOf(second).get("idempotency-key"))
})

test("the page keeps the key of an upload with an unknown outcome after the drawer closes", async () => {
  const user = userEvent.setup()
  const internal = { type: "/problems/internal", title: "The upload did not finish", status: 500, command: COMMAND }
  const calls = mount([() => problem(500, internal), () => json({ revision: 4 })])
  let drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await within(drawer).findByText(word("blocklists.upload.unknown"))
  // Back, then a close that discards the form.
  await user.click(within(drawer).getByRole("button", { name: "Back" }))
  await user.click(await within(drawer).findByRole("button", { name: "Cancel" }))
  await user.click(await within(drawer).findByRole("button", { name: "Discard changes" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
  drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 2))
  const [first, second] = puts(calls).map((call) => headersOf(call).get("idempotency-key"))
  assert.equal(second, first, "the same upload sends the same key")
})

test("Upload a new version shows the name of its row as text, and sends the file under that name", async () => {
  const user = userEvent.setup()
  const calls = mount([() => json({ revision: 4 })])
  await user.click(await screen.findByRole("button", { name: "Actions of ours" }))
  await user.click(await screen.findByRole("menuitem", { name: "Upload a new version" }))
  const drawer = await screen.findByRole("dialog", { name: "Upload a new version" })
  assert.equal(within(drawer).queryByRole("textbox", { name: "Name" }) === null, true, "the name is no field")
  assert.equal((drawer.textContent ?? "").includes("ours"), true)
  await review(user, drawer, null, ["new.example\n"])
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 1))
  assert.equal(puts(calls)[0]?.url, "/api/blocking/sources/ours/list?action=block")
  assert.equal(headersOf(puts(calls)[0]).get("if-match"), serverTag(3))
})

const STALE = { type: "/problems/stale-revision", title: "Another change came first", status: 409 }

test("a 409 stale-revision reads again and says so, and the next send carries the tag of the new read", async () => {
  const user = userEvent.setup()
  const calls = mount([
    (server) => {
      server.revision = 4
      return problem(409, STALE)
    },
    () => json({ revision: 5 }),
  ])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await within(drawer).findByText(word("blocklists.upload.stale"))
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 2))
  assert.equal(headersOf(puts(calls)[0]).get("if-match"), serverTag(3))
  assert.equal(headersOf(puts(calls)[1]).get("if-match"), serverTag(4))
})

test("a 409 stale-revision whose new read holds a list of the same name sends nothing more", async () => {
  const user = userEvent.setup()
  const calls = mount([
    (server) => {
      server.revision = 4
      server.source = [...server.source, { id: "mine", url: "https://other.example/mine.txt" }]
      return problem(409, STALE)
    },
  ])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  // The new read names mine, so the upload would replace that list: the button goes off.
  const send = within(drawer).getByRole("button", { name: "Upload and save" })
  await waitFor(() => assert.equal(send.hasAttribute("disabled"), true, "the send waits"))
  assert.equal((drawer.textContent ?? "").includes(word("blocklists.upload.stale")), false)
  assert.equal(puts(calls).length, 1)
})

test("a 202 of an upload gives the info toast that the server still reads the list", async () => {
  const user = userEvent.setup()
  mount([() => json({ revision: 4, pass_running: true }, 202)])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
  assert.deepEqual(toasts, [["info", "mine is saved. The server still reads it. Read again in a minute."]])
})

test("a file with a byte order mark goes as its text alone", async () => {
  const user = userEvent.setup()
  const calls = mount([() => json({ revision: 4 })])
  // The text of a body drops a byte order mark, so the bytes of each upload are kept as they go.
  const sent: number[][] = []
  const inner = globalThis.fetch
  vi.stubGlobal("fetch", async (input: Request) => {
    if (input.method === "PUT") sent.push([...new Uint8Array(await input.clone().arrayBuffer())])
    return inner(input)
  })
  const drawer = await openUpload(user)
  await review(user, drawer, "mine", [new Uint8Array([0xef, 0xbb, 0xbf]), "ads.example\n"])
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 1))
  assert.deepEqual(sent, [[...new TextEncoder().encode("ads.example\n")]])
})

// The command that the 500 and the 503 of an unknown outcome name, and its row in the history.
const COMMAND = "api:2644e6b680cedf4d73fba923"
const unsettled = { type: "/problems/internal", title: "The upload did not finish", status: 500, command: COMMAND }
const historyRow = (state: string, problem?: string) => ({
  revision: 4,
  command: COMMAND,
  state,
  at: 1_789_137_416,
  origin: "api",
  restorable: false,
  running: state === "activated",
  summary: "upload of mine",
  ...(problem === undefined ? {} : { problem }),
})
const gets = (calls: Call[], path: string) =>
  calls.filter((call) => call.init.method === "GET" && call.url.startsWith(path))

// Sends the upload of "mine", which gets the answers of the test, up to the line of an unknown
// outcome.
async function unknownUpload(user: User) {
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await within(drawer).findByText(word("blocklists.upload.unknown"))
  return drawer
}

test("Read again after an unknown outcome finds the command as activated, and the upload is saved", async () => {
  const user = userEvent.setup()
  let rows: unknown[] = []
  const client = makeQueryClient()
  // A landed upload runs the actions of a 200 on the cache, such as a new read of the health.
  const marked: unknown[] = []
  const invalidate = client.invalidateQueries.bind(client)
  vi.spyOn(client, "invalidateQueries").mockImplementation((filters, options) => {
    marked.push(filters?.queryKey)
    return invalidate(filters, options)
  })
  const calls = mount([() => problem(500, unsettled), () => json({ revision: 5 })], () => rows, client)
  const drawer = await unknownUpload(user)
  rows = [historyRow("activated")]
  await user.click(within(drawer).getByRole("button", { name: word("settings.readAgain") }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
  assert.deepEqual(toasts, [["saved", word("blocklists.upload.saved", { id: "mine", revision: "4" })]])
  assert.equal(gets(calls, "/api/revisions")[0]?.url, "/api/revisions?limit=200")
  await waitFor(() =>
    assert.equal(
      marked.some((key) => JSON.stringify(key) === JSON.stringify(keys.health)),
      true,
    ),
  )
  // The key settled, so a new upload of the same file is a new change, with a new key.
  const again = await openUpload(user)
  await review(user, again, "mine")
  await user.click(within(again).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 2))
  const [first, second] = puts(calls).map((call) => headersOf(call).get("idempotency-key"))
  assert.notEqual(second, first)
})

// The session of an account, as a login in this or in another tab puts it in the store.
const loginOf = (id: string, user: string) =>
  session.set({ identity: { id, user, role: "admin" }, csrf: `token-${id}` })

test("a landed upload that the history names after another account came gives that account no toast", async () => {
  for (const [next, count] of [
    ["2", 0],
    ["1", 1],
  ] as const) {
    loginOf("1", "ada")
    const user = userEvent.setup()
    let release: (rows: unknown[]) => void = () => undefined
    const held = new Promise<unknown[]>((resolve) => (release = resolve))
    const calls = mount([() => problem(500, unsettled)], () => held)
    const drawer = await unknownUpload(user)
    await user.click(within(drawer).getByRole("button", { name: word("settings.readAgain") }))
    await waitFor(() => assert.equal(gets(calls, "/api/revisions").length, 1))
    act(() => loginOf(next, "next"))
    release([historyRow("activated")])
    await act(async () => new Promise((done) => setTimeout(done, 50)))
    assert.equal(toasts.length, count, `account ${next}`)
    cleanup()
    session.clear()
  }
})

test("while Read again asks the history, the send is held, and a click sends nothing", async () => {
  const user = userEvent.setup()
  let release: (rows: unknown[]) => void = () => undefined
  const held = new Promise<unknown[]>((resolve) => (release = resolve))
  const calls = mount([() => problem(500, unsettled), () => json({ revision: 4 })], () => held)
  const drawer = await unknownUpload(user)
  const readAgain = within(drawer).getByRole("button", { name: word("settings.readAgain") })
  await user.click(readAgain)
  await waitFor(() => assert.equal(readAgain.getAttribute("aria-disabled"), "true"))
  const send = within(drawer).getByRole("button", { name: "Upload and save" })
  assert.equal(send.getAttribute("aria-disabled"), "true")
  await user.click(send)
  assert.equal(puts(calls).length, 1, "the held send sends nothing")
  release([])
  await waitFor(() => assert.equal(readAgain.getAttribute("aria-disabled"), null))
  assert.equal(send.getAttribute("aria-disabled"), null)
  await user.click(send)
  await waitFor(() => assert.equal(puts(calls).length, 2))
})

test("Read again after a 503 still-writing finds the command as failed, and the review shows its reason", async () => {
  const user = userEvent.setup()
  const still = { type: "/problems/still-writing", title: "Still writing", status: 503, command: COMMAND }
  const reason = "another source reads blocklists/mine.txt"
  const calls = mount(
    [() => problem(503, still), () => problem(503, still), () => problem(503, still), () => json({ revision: 5 })],
    () => [historyRow("failed", reason)],
  )
  const drawer = await unknownUpload(user)
  await user.click(within(drawer).getByRole("button", { name: word("settings.readAgain") }))
  await within(drawer).findByText(word("problem.commandRefused"))
  assert.ok(within(drawer).getByText(reason))
  assert.equal(within(drawer).queryByText(word("blocklists.upload.unknown")) === null, true)
  assert.deepEqual(toasts, [])
  // The key settled, so the next send of the same file takes a new key.
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 4))
  const keys = puts(calls).map((call) => headersOf(call).get("idempotency-key"))
  assert.notEqual(keys[3], keys[0])
})

for (const [what, rows] of [
  ["a row of a change that still runs", [historyRow("staged")]],
  ["no row of the command on the newest page", [{ ...historyRow("activated"), command: "api:other" }]],
] as const) {
  test(`Read again with ${what} keeps the line of an unknown outcome and the key`, async () => {
    const user = userEvent.setup()
    const calls = mount([() => problem(500, unsettled), () => json({ revision: 4 })], () => [...rows])
    const drawer = await unknownUpload(user)
    await user.click(within(drawer).getByRole("button", { name: word("settings.readAgain") }))
    await waitFor(() => assert.equal(gets(calls, "/api/revisions").length, 1))
    await waitFor(() =>
      assert.equal(
        within(drawer)
          .getByRole("button", { name: word("settings.readAgain") })
          .getAttribute("aria-disabled"),
        null,
      ),
    )
    assert.ok(within(drawer).getByText(word("blocklists.upload.unknown")))
    await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
    await waitFor(() => assert.equal(puts(calls).length, 2))
    const [first, second] = puts(calls).map((call) => headersOf(call).get("idempotency-key"))
    assert.equal(second, first, "the resend keeps the key")
  })
}

test("a 500 that names no command shows the words of the server, and the next send takes a new key", async () => {
  const user = userEvent.setup()
  const plain = { type: "/problems/internal", title: "The upload did not start", status: 500 }
  const calls = mount([() => problem(500, plain), () => json({ revision: 4 })])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await within(drawer).findByText("The upload did not start")
  assert.equal(within(drawer).queryByText(word("blocklists.upload.unknown")) === null, true)
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await waitFor(() => assert.equal(puts(calls).length, 2))
  const [first, second] = puts(calls).map((call) => headersOf(call).get("idempotency-key"))
  assert.notEqual(second, first)
})

test("a 409 list-shared names the other source under Name, from its member source", async () => {
  const user = userEvent.setup()
  const shared = {
    type: "/problems/list-shared",
    title: "Another source reads this file",
    status: 409,
    detail: "the source tiny reads blocklists/mine.txt too",
    source: "tiny",
  }
  mount([() => problem(409, shared)])
  const drawer = await openUpload(user)
  await review(user, drawer, "mine")
  await user.click(within(drawer).getByRole("button", { name: "Upload and save" }))
  await within(drawer).findByText(word("blocklists.upload.shared", { other: "tiny", id: "mine" }))
})
