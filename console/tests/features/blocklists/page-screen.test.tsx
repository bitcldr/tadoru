// The Blocklists page of features/blocklists/page.tsx, rendered: the totals of the header, the
// actions of a row and of the page, the line of the setting off, the known lists for a writer
// alone, the back of the form of a known list, and the key of a delete whose outcome is unknown.
// The server is a stub of fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Blocklists } from "@/features/blocklists/page"
import type { KnownList, SourceReport } from "@/lib/api/blocklists"
import { makeQueryClient } from "@/lib/api/query-client"
import type { Entry } from "@/lib/drafts/list-changes"

import { english, headersOf, json, problem, serverTag } from "../../helpers.ts"
import { address, focused, serve, session } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))

const COUNTS = {
  lines: 0,
  candidates: 0,
  duplicates: 0,
  ignored: 0,
  unsupported: 0,
  invalid: 0,
  cancelled: 0,
  cancels_unmatched: 0,
  unread: { modifier: 0, regex: 0, wildcard: 0, leading_dot: 0, cosmetic: 0, url: 0, other: 0 },
}
const AT = 1_792_374_012

// ads serves 1,200 rules in 2,048 bytes. trackers serves 300 rules in 1,024 bytes, and its last
// pass was refused with a checksum. ours is an uploaded list whose last pass was refused with no
// checksum.
const SOURCES: Entry[] = [
  { id: "ads", url: "https://lists.example/ads.txt" },
  { id: "trackers", url: "https://lists.example/trackers.txt" },
  { id: "ours", path: "blocklists/ours.txt" },
]
const REPORTS: SourceReport[] = [
  {
    id: "ads",
    action: "block",
    uploaded: false,
    origin: SOURCES[0]?.url as string,
    state: "ok",
    serving: { rules: 1200, bytes: 2048, counts: COUNTS },
  },
  {
    id: "trackers",
    action: "block",
    uploaded: false,
    origin: SOURCES[1]?.url as string,
    state: "ok",
    serving: { rules: 300, bytes: 1024, counts: COUNTS },
    last_attempt: { state: "refused", at: AT, refused: "c".repeat(64), problem: "It lost half of its rules." },
  },
  {
    id: "ours",
    action: "block",
    uploaded: true,
    origin: "blocklists/ours.txt",
    state: "refused",
    last_attempt: { state: "refused", at: AT, refused: null },
  },
]
const KNOWN: KnownList[] = [
  {
    id: "fixes",
    title: "Fixes",
    publisher: "Example",
    url: "https://example.org/fixes.txt",
    homepage: "https://example.org/",
    license: "MIT",
    topic: "fixes",
    action: "allow",
    format: "abp",
    subtree: false,
    names: 10,
    as_of: "2026-09-15",
  },
]

type Server = { settings: Record<string, unknown>; revision: number; delete?: () => Response }

// blocking.toml as `settings` holds it, with the tag of its revision, the reports of REPORTS, the
// known lists, and the answer of a delete and of a save where a test gives one. Each other call is
// 404.
function mount(
  settings: Record<string, unknown> = {},
  remove?: () => Response,
  patch?: () => Response,
  revisions: () => unknown[] = () => [],
) {
  address.reset()
  const server: Server = { settings: { source: SOURCES, block: [], allow: [], regex: [], ...settings }, revision: 3 }
  const calls = serve(({ method, url }) => {
    if (method === "GET" && url === "/api/blocking")
      return json(server.settings, 200, { etag: serverTag(server.revision) })
    if (method === "GET" && url === "/api/blocking/sources") return json(REPORTS)
    if (method === "GET" && url === "/api/blocking/catalog") return json(KNOWN)
    if (method === "GET" && url === "/api/clients") return json({ clients: [], file: {}, groups: [] })
    if (method === "GET" && url.startsWith("/api/revisions")) return json(revisions())
    if (method === "DELETE" && remove) return remove()
    if (method === "PATCH" && url === "/api/blocking" && patch) return patch()
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Blocklists />
    </QueryClientProvider>,
  )
  return { calls, server }
}

const text = () => document.body.textContent ?? ""

test("the header sums the lists, the rules and the size of the lists that serve", async () => {
  mount()
  await screen.findByRole("button", { name: "Actions of ads" })
  await waitFor(() => assert.equal(text().includes("3 lists"), true, "the count of the lists"))
  assert.equal(text().includes("1,500 rules"), true, "the rules")
  assert.equal(text().includes(String(english("blocklists.totalSize")).replace("{{size}}", "3.1 kB")), true, "the size")
})

const rowNames = () => screen.getAllByRole("button", { name: /^Show / }).map((button) => button.textContent)

test("a writer gets Refresh in the menu of a row, Accept of a refused copy, and Refresh all", async () => {
  const user = userEvent.setup()
  mount()
  const menu = await screen.findByRole("button", { name: "Actions of trackers" })
  await user.click(menu)
  const items = (await screen.findAllByRole("menuitem")).map((item) => item.textContent)
  assert.deepEqual(items.slice(0, 3), ["Refresh", "Accept this copy", "Edit"])
  // ours has no checksum, so it cannot be accepted, and says so.
  assert.equal(text().includes(String(english("blocklists.noChecksum"))), true)
  await user.click(screen.getByRole("menuitem", { name: "Accept this copy" }))
  const question = await screen.findByRole("alertdialog")
  assert.equal(within(question).getByRole("button", { name: "Serve this copy" }) !== null, true)
  await user.click(within(question).getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(focused(), "Actions of trackers"))
})

test("the lists with a problem come first, each with its reason", async () => {
  mount()
  await waitFor(() => assert.deepEqual(rowNames(), ["trackers", "ours", "ads"]))
  assert.equal(text().includes("It lost half of its rules."), true)
  assert.equal(text().includes("https://lists.example/ads.txt"), false, "the address is in the panel of the list")
})

test("the name of a list opens it in full, and an action of its menu closes the panel", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Show ads" }))
  const panel = await screen.findByRole("dialog", { name: "ads" })
  assert.equal(panel.textContent?.includes("https://lists.example/ads.txt"), true)
  assert.equal(panel.textContent?.includes("2 kB"), true, "the size")
  await user.click(within(panel).getByRole("button", { name: "Actions" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  await screen.findByRole("dialog", { name: "Change ads" })
  await waitFor(() => assert.equal(screen.queryByRole("dialog", { name: "ads" }) === null, true))
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(focused(), "Actions of ads"))
})

test("a close of the panel gives the focus back to the name", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Show ads" }))
  await screen.findByRole("dialog", { name: "ads" })
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(focused(), "Show ads"))
})

test("the setting off shows a line that links to the setting", async () => {
  mount({ enabled: false })
  const line = await screen.findByText(String(english("blocklists.settingOff")))
  assert.equal(line.classList.contains("text-ochre"), true)
  const link = screen.getByRole("link", { name: "Open the setting" })
  assert.equal(link.getAttribute("href"), "/settings/blocking/?setting=enabled")
})

test("with blocking on, the page shows no line of the setting", async () => {
  mount({ enabled: true })
  await screen.findByRole("button", { name: "Actions of ads" })
  assert.equal(text().includes(String(english("blocklists.settingOff"))), false)
})

test("a viewer gets no known lists, no Add a list, and Download the file alone in a menu", async () => {
  const user = userEvent.setup()
  session.role = "viewer"
  try {
    mount()
    await screen.findByText("trackers")
    assert.equal(screen.queryByRole("button", { name: "Add a known list" }) === null, true)
    assert.equal(screen.queryByRole("button", { name: "Add a list" }) === null, true)
    // A list at a web address has no file, so its row has no menu.
    assert.equal(screen.queryByRole("button", { name: "Actions of ads" }) === null, true)
    await user.click(screen.getByRole("button", { name: "Actions of ours" }))
    const items = await screen.findAllByRole("menuitem")
    assert.deepEqual(
      items.map((item) => item.textContent),
      ["Download the file"],
    )
  } finally {
    session.role = "admin"
  }
})

test("the form of a known list reads a web address, and goes back to the picker after it asks", async () => {
  const user = userEvent.setup()
  const { calls } = mount()
  await user.click(await screen.findByRole("button", { name: "Add a known list" }))
  const drawer = await screen.findByRole("dialog")
  // Enter in the search sends nothing, picks nothing and opens no form, because the picker is no
  // form.
  const find = within(drawer).getByRole("searchbox", { name: "Find a list" })
  await user.type(find, "fix{Enter}")
  assert.equal(calls.filter((call) => call.init.method !== "GET").length, 0)
  assert.equal(within(drawer).queryByRole("textbox", { name: "Name" }) === null, true, "no form opened")
  const fixes = within(drawer).getByRole("radio", { name: /Fixes/ })
  assert.equal(fixes.getAttribute("aria-checked"), "false", "Enter picked no list")
  await user.click(fixes)
  await user.click(within(drawer).getByRole("button", { name: "Use this list" }))
  const name = await within(drawer).findByRole("textbox", { name: "Name" })
  // A known list is at a web address, so the form offers no other place.
  assert.equal(within(drawer).queryByRole("combobox", { name: "Where the list is" }) === null, true)
  assert.equal((drawer.textContent ?? "").includes("A web address"), true)
  assert.equal(within(drawer).queryByRole("textbox", { name: "Web address" }) !== null, true)
  await user.type(name, "-2")
  await user.click(within(drawer).getByRole("button", { name: "Back" }))
  assert.equal(within(drawer).getByRole("button", { name: "Discard and go back" }) !== null, true)
  assert.equal(text().includes("Click again to go back without your changes."), true)
  await user.click(within(drawer).getByRole("button", { name: "Discard and go back" }))
  await within(drawer).findByRole("button", { name: "Use this list" })
  assert.equal(screen.queryByRole("dialog") !== null, true, "the drawer stays open")
})

test("a delete with an unknown outcome sends its key again, and a read with a new tag gives a new key", async () => {
  const user = userEvent.setup()
  const internal = { type: "/problems/internal", title: "The delete did not finish", status: 500, command: "api:7" }
  const { calls, server } = mount({}, () => problem(500, internal))
  const deletes = () => calls.filter((call) => call.init.method === "DELETE")
  const review = async () => {
    await user.click(await screen.findByRole("button", { name: "Actions of ours" }))
    await user.click(await screen.findByRole("menuitem", { name: "Delete" }))
    return screen.findByRole("dialog")
  }
  let drawer = await review()
  await user.click(within(drawer).getByRole("button", { name: "Delete list and file" }))
  await within(drawer).findByText(String(english("blocklists.deleteUnknown")))
  await user.click(within(drawer).getByRole("button", { name: "Delete list and file" }))
  await waitFor(() => assert.equal(deletes().length, 2))
  const [first, second] = deletes().map((call) => headersOf(call).get("idempotency-key"))
  assert.equal(second, first, "the same delete sends the same key")
  assert.equal(headersOf(deletes()[1]).get("if-match"), serverTag(3))
  await user.click(within(drawer).getByRole("button", { name: "Back" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  // Another session saved blocking.toml: the read moves to revision 4.
  server.revision = 4
  await user.click(screen.getByRole("button", { name: "Read again" }))
  await waitFor(() => assert.equal(calls.filter((call) => call.url === "/api/blocking").length >= 2, true))
  drawer = await review()
  await user.click(within(drawer).getByRole("button", { name: "Delete list and file" }))
  await waitFor(() => assert.equal(deletes().length, 3))
  assert.notEqual(headersOf(deletes()[2]).get("idempotency-key"), first, "a new read takes a new key")
  assert.equal(headersOf(deletes()[2]).get("if-match"), serverTag(4))
})

test("Read again after an unknown outcome of a delete finds its command in the history, and the review closes", async () => {
  const user = userEvent.setup()
  const internal = { type: "/problems/internal", title: "The delete did not finish", status: 500, command: "api:7" }
  let rows: unknown[] = []
  const { calls } = mount(
    {},
    () => problem(500, internal),
    undefined,
    () => rows,
  )
  await user.click(await screen.findByRole("button", { name: "Actions of ours" }))
  await user.click(await screen.findByRole("menuitem", { name: "Delete" }))
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByRole("button", { name: "Delete list and file" }))
  await within(drawer).findByText(String(english("blocklists.deleteUnknown")))
  // A row of another command keeps the line.
  rows = [
    {
      revision: 4,
      command: "api:other",
      state: "activated",
      at: AT,
      origin: "api",
      restorable: false,
      running: true,
      summary: "",
    },
  ]
  await user.click(within(drawer).getByRole("button", { name: "Read again" }))
  await waitFor(() => assert.equal(calls.filter((call) => call.url.startsWith("/api/revisions")).length, 1))
  assert.ok(await within(drawer).findByText(String(english("blocklists.deleteUnknown"))))
  rows = [{ ...(rows[0] as object), command: "api:7" }]
  await waitFor(() =>
    assert.equal(within(drawer).getByRole("button", { name: "Read again" }).getAttribute("aria-disabled"), null),
  )
  await user.click(within(drawer).getByRole("button", { name: "Read again" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  assert.equal(calls.filter((call) => call.init.method === "DELETE").length, 1)
})

test("Read again that finds a delete refused shows the reason, and the next delete takes a new key", async () => {
  const user = userEvent.setup()
  const internal = { type: "/problems/internal", title: "The delete did not finish", status: 500, command: "api:7" }
  const reason = "a group names the list ours"
  const answers = [() => problem(500, internal), () => json({ revision: 5 })]
  const row = { revision: 4, command: "api:7", state: "failed", problem: reason, at: AT, origin: "api" }
  const { calls } = mount(
    {},
    () => (answers.shift() ?? answers[0]!)(),
    undefined,
    () => [{ ...row, restorable: false, running: false, summary: "" }],
  )
  await user.click(await screen.findByRole("button", { name: "Actions of ours" }))
  await user.click(await screen.findByRole("menuitem", { name: "Delete" }))
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByRole("button", { name: "Delete list and file" }))
  await within(drawer).findByText(String(english("blocklists.deleteUnknown")))
  await user.click(within(drawer).getByRole("button", { name: "Read again" }))
  await within(drawer).findByText(reason)
  assert.ok(within(drawer).getByText(String(english("problem.commandRefused"))))
  await user.click(within(drawer).getByRole("button", { name: "Delete list and file" }))
  const deletes = () => calls.filter((call) => call.init.method === "DELETE")
  await waitFor(() => assert.equal(deletes().length, 2))
  const [first, second] = deletes().map((call) => headersOf(call).get("idempotency-key"))
  assert.notEqual(second, first, "a refused delete settles its key")
})

// The pairs of the list of places of a refusal, as label and value.
const placesOf = (root: ParentNode) =>
  [...root.querySelectorAll("dl > div")].map(
    (pair) => `${pair.querySelector("dt")?.textContent}: ${pair.querySelector("dd")?.textContent}`,
  )

// The removal of ads, then a save that the server refuses with the problem, and then Back.
async function refusedSave(file: string, setting: string, detail: string) {
  const user = userEvent.setup()
  const refused = { type: "/problems/invalid-configuration", title: "The file is not valid", status: 422 }
  mount({}, undefined, () => problem(422, { ...refused, detail, file, setting }))
  await user.click(await screen.findByRole("button", { name: "Actions of ads" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  await user.click(await screen.findByRole("button", { name: "Review and save" }))
  const review = await screen.findByRole("dialog")
  await user.click(within(review).getByRole("button", { name: "Save changes" }))
  await within(review).findByText(detail, { exact: false })
  await user.click(within(review).getByRole("button", { name: "Back" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
}

// A refusal that names no row of the table shows above the table, with its file and its setting.
// A refusal of clients.toml keeps the link to the Devices page under it.
test("a refusal of clients.toml that names no row shows above the table with its places and the link to Devices", async () => {
  const detail = "The group kids names the list ads."
  await refusedSave("config/clients.toml", "groups.kids.blocklists", detail)
  const places = document.querySelector("dl")
  assert.ok(places, "the refusal shows no places")
  assert.deepEqual(placesOf(document), ["File: clients.toml", "Setting: groups.kids.blocklists"])
  assert.equal(text().split(detail).length - 1, 1, "the refusal shows once")
  const table = screen.getByRole("table")
  assert.equal(Boolean(places.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING), true)
  const link = screen.getByRole("link", { name: String(english("blocklists.toDevices")) })
  assert.equal(link.getAttribute("href"), "/devices/")
  assert.equal(Boolean(places.compareDocumentPosition(link) & Node.DOCUMENT_POSITION_FOLLOWING), true)
  assert.equal(Boolean(link.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING), true)
})

test("a refusal of blocking.toml that names no row shows above the table with no link to Devices", async () => {
  const detail = "The lists hold more names than the server takes."
  await refusedSave("config/blocking.toml", "limits.names", detail)
  assert.deepEqual(placesOf(document), ["File: blocking.toml", "Setting: limits.names"])
  assert.equal(screen.queryByRole("link", { name: String(english("blocklists.toDevices")) }) === null, true)
})
