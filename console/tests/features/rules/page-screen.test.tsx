// The Rules page of features/rules/page.tsx, rendered: a refusal under a row that the filter hides,
// "Export" for every role and "Import from a file" for a writer, and the import of a file: it waits
// for the changes of the draft, sends the decoded text with the tag of the read, opens the tab of
// its list, and shows a refusal with its line, its file and its setting. The server is a stub of
// fetch.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Rules } from "@/features/rules/page"
import { makeQueryClient } from "@/lib/api/query-client"

import { english, headersOf, json, problem, serverTag } from "../../helpers.ts"
import { address, serve, session } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))

type Answer = (body: string) => Response

// blocking.toml with two blocked names, the tag of revision 3, and the answers of a PATCH and of
// an import where a test gives them. Each other call is 404.
function mount(answers: { patch?: Answer; import?: Answer; revisions?: () => unknown[] } = {}) {
  address.reset()
  // happy-dom lays out nothing, so the virtual list draws no row in a box with no height.
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(600)
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(800)
  const read = { block: [{ name: "ads.example" }, { name: "tracker.example" }], allow: [], regex: [] }
  const calls = serve(({ method, url, body }) => {
    if (method === "GET" && url === "/api/blocking") return json(read, 200, { etag: serverTag(3) })
    if (method === "PATCH" && url === "/api/blocking" && answers.patch) return answers.patch(body)
    if (method === "POST" && url.startsWith("/api/blocking/import?") && answers.import) return answers.import(body)
    if (method === "GET" && url.startsWith("/api/revisions") && answers.revisions) return json(answers.revisions())
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <Rules />
    </QueryClientProvider>,
  )
  return calls
}

const NOT_A_NAME = { type: "/problems/invalid-configuration", title: "The file is not valid", status: 422 }

// The labels and the values of the lists of words of an element, such as the facts and the
// places of a review.
const pairs = (element: HTMLElement) =>
  [...element.querySelectorAll("dt")].map((term) => [term.textContent, term.nextElementSibling?.textContent])

// "Import from a file": the list, then the file, then the review.
async function importFile(user: ReturnType<typeof userEvent.setup>, list: string, file: File) {
  await user.click(await screen.findByRole("button", { name: "Import from a file" }))
  const drawer = await screen.findByRole("dialog")
  await user.click(within(drawer).getByRole("combobox", { name: "Into" }))
  await user.click(await screen.findByRole("option", { name: list }))
  const input = drawer.querySelector<HTMLInputElement>("input[type=file]")
  assert.ok(input, "the drawer has no input of a file")
  await user.upload(input, file)
  await user.click(within(drawer).getByRole("button", { name: "Review and save" }))
  return drawer
}

// The element of the text, and whether `first` comes before `second` in the page.
const textOf = (text: string) => screen.getByText(text, { exact: false })
const before = (first: Element, second: Element) =>
  Boolean(first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING)

test("a refusal under a row that the filter hides shows above the rows, and above the empty state", async () => {
  const user = userEvent.setup()
  const detail = "tracker.example.org is not in the shape of a name."
  mount({ patch: () => problem(422, { ...NOT_A_NAME, detail, file: "blocking.toml", setting: "block[1]" }) })
  await user.click(await screen.findByRole("button", { name: "Actions of tracker.example" }))
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }))
  const form = await screen.findByRole("dialog")
  await user.type(within(form).getByRole("textbox", { name: "Name" }), ".org")
  await user.click(within(form).getByRole("button", { name: "Done" }))
  await user.click(await screen.findByRole("button", { name: "Review and save" }))
  const review = await screen.findByRole("dialog")
  await user.click(within(review).getByRole("button", { name: "Save changes" }))
  await within(review).findByText(detail, { exact: false })
  await user.click(within(review).getByRole("button", { name: "Back" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  const find = screen.getByRole("searchbox", { name: "Find a name" })
  await user.type(find, "ads")
  await waitFor(() =>
    assert.equal(screen.queryByRole("button", { name: "Actions of tracker.example.org" }) === null, true),
  )
  assert.equal((document.body.textContent ?? "").split(detail).length - 1, 1, "the refusal shows once")
  assert.equal(before(textOf(detail), screen.getByRole("button", { name: "Actions of ads.example" })), true)
  // A filter that keeps no row shows the empty state, and the refusal above it.
  await user.type(find, "-none")
  const empty = await screen.findByText("No entry holds ads-none.")
  assert.equal((document.body.textContent ?? "").split(detail).length - 1, 1, "the refusal shows once")
  assert.equal(before(textOf(detail), empty), true)
})

test("an admin gets Export and Import from a file", async () => {
  mount()
  await screen.findByRole("button", { name: "Actions of ads.example" })
  assert.equal(screen.queryByRole("button", { name: "Export" }) !== null, true)
  assert.equal(screen.queryByRole("button", { name: "Import from a file" }) !== null, true)
})

test("a viewer gets Export and no import", async () => {
  session.role = "viewer"
  try {
    mount()
    await screen.findByRole("button", { name: "Export" })
    assert.equal(screen.queryByRole("button", { name: "Import from a file" }) === null, true)
  } finally {
    session.role = "admin"
  }
})

test("an import waits while the draft holds a change", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(await screen.findByRole("button", { name: "Actions of ads.example" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  await user.click(await screen.findByRole("button", { name: "Import from a file" }))
  const drawer = await screen.findByRole("dialog")
  assert.equal(
    within(drawer).getByRole("status").textContent,
    "An import saves at once. Save or discard your changes first.",
  )
  assert.equal(within(drawer).getByRole("button", { name: "Review and save" }).hasAttribute("disabled"), true)
})

test("an import sends the text of the file with the tag of the read, and opens the tab of its list", async () => {
  const user = userEvent.setup()
  const calls = mount({ import: () => json({ revision: 4, added: 1, already: 0 }) })
  const drawer = await importFile(user, "Allowed names", new File(["cdn.example.org\n"], "names.txt"))
  assert.deepEqual(pairs(drawer).slice(0, 1), [["File", "names.txt, 16 B"]])
  await user.click(within(drawer).getByRole("button", { name: "Import and save" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer closed"))
  const sent = calls.find((call) => call.init.method === "POST")
  // The body is the text of the file, as the page decoded it, and never the file itself.
  assert.equal(sent?.url, "/api/blocking/import?into=allow")
  assert.equal(sent?.init.body, "cdn.example.org\n")
  assert.equal(headersOf(sent).get("content-type")?.startsWith("text/plain"), true)
  assert.equal(headersOf(sent).get("if-match"), serverTag(3))
  const tab = screen.getByRole("tab", { name: /^Allowed names/ })
  await waitFor(() => assert.equal(tab.getAttribute("aria-selected"), "true"))
})

test("Read again after an unknown outcome of an import shows the reason of its failed row", async () => {
  const user = userEvent.setup()
  const unsettled = { type: "/problems/internal", title: "The import did not finish", status: 500, command: "api:9" }
  const reason = "the import holds a name that blocking.toml cannot take"
  const row = { revision: 4, command: "api:9", state: "failed", problem: reason, at: 1, origin: "api" }
  const answers = [() => problem(500, unsettled), () => json({ revision: 5, added: 1, already: 0 })]
  const calls = mount({
    import: () => (answers.shift() ?? answers[0]!)(),
    revisions: () => [{ ...row, restorable: false, running: false, summary: "" }],
  })
  const drawer = await importFile(user, "Allowed names", new File(["cdn.example.org\n"], "names.txt"))
  await user.click(within(drawer).getByRole("button", { name: "Import and save" }))
  await within(drawer).findByText(String(english("rules.import.unknown")))
  await user.click(within(drawer).getByRole("button", { name: "Read again" }))
  await within(drawer).findByText(reason)
  assert.equal(within(drawer).queryByText(String(english("rules.import.unknown"))) === null, true)
  assert.equal(calls.filter((call) => call.url.startsWith("/api/revisions")).length, 1)
  // The refused import settled its key, so the next import of the same file takes a new key.
  await user.click(within(drawer).getByRole("button", { name: "Import and save" }))
  const imports = () => calls.filter((call) => call.init.method === "POST")
  await waitFor(() => assert.equal(imports().length, 2))
  const [first, second] = imports().map((call) => headersOf(call).get("idempotency-key"))
  assert.notEqual(second, first)
})

test("Read again that finds an import landed closes the review, and the next import takes a new key", async () => {
  const user = userEvent.setup()
  const unsettled = { type: "/problems/internal", title: "The import did not finish", status: 500, command: "api:9" }
  const row = { revision: 4, command: "api:9", state: "activated", at: 1, origin: "api" }
  const answers = [() => problem(500, unsettled), () => json({ revision: 5, added: 1, already: 0 })]
  const calls = mount({
    import: () => (answers.shift() ?? answers[0]!)(),
    revisions: () => [{ ...row, restorable: false, running: true, summary: "" }],
  })
  let drawer = await importFile(user, "Allowed names", new File(["cdn.example.org\n"], "names.txt"))
  await user.click(within(drawer).getByRole("button", { name: "Import and save" }))
  await within(drawer).findByText(String(english("rules.import.unknown")))
  await user.click(within(drawer).getByRole("button", { name: "Read again" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  drawer = await importFile(user, "Allowed names", new File(["cdn.example.org\n"], "names.txt"))
  await user.click(within(drawer).getByRole("button", { name: "Import and save" }))
  const imports = () => calls.filter((call) => call.init.method === "POST")
  await waitFor(() => assert.equal(imports().length, 2))
  const [first, second] = imports().map((call) => headersOf(call).get("idempotency-key"))
  assert.notEqual(second, first)
})

test("a refusal of the import shows its line, its file and its setting in the review", async () => {
  const user = userEvent.setup()
  const detail = "Line 2 is not a name."
  mount({
    import: () => problem(422, { ...NOT_A_NAME, detail, line: 2, file: "config/blocking.toml", setting: "allow" }),
  })
  const drawer = await importFile(user, "Allowed names", new File(["cdn.example.org\n-\n"], "names.txt"))
  await user.click(within(drawer).getByRole("button", { name: "Import and save" }))
  await within(drawer).findByText(detail, { exact: false })
  const places = pairs(drawer)
  for (const place of [
    ["Line", "2"],
    ["File", "blocking.toml"],
    ["Setting", "allow"],
  ]) {
    assert.equal(
      places.some(([label, value]) => label === place[0] && value === place[1]),
      true,
      place.join(" "),
    )
  }
})

// A refusal that names no row of a list shows above the tabs, with the words of the server, then
// its file and its setting.
test("a refusal that names no row shows above the tabs with its file and its setting", async () => {
  const user = userEvent.setup()
  const detail = "The lists hold more names than the server takes."
  mount({ patch: () => problem(422, { ...NOT_A_NAME, detail, file: "config/blocking.toml", setting: "limits.names" }) })
  await user.click(await screen.findByRole("button", { name: "Actions of ads.example" }))
  await user.click(await screen.findByRole("menuitem", { name: "Remove" }))
  const question = await screen.findByRole("alertdialog")
  await user.click(within(question).getByRole("button", { name: "Remove" }))
  await user.click(await screen.findByRole("button", { name: "Review and save" }))
  const review = await screen.findByRole("dialog")
  await user.click(within(review).getByRole("button", { name: "Save changes" }))
  await within(review).findByText(detail, { exact: false })
  await user.click(within(review).getByRole("button", { name: "Back" }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the review closed"))
  assert.equal((document.body.textContent ?? "").split(detail).length - 1, 1, "the refusal shows once")
  const places = document.querySelector("dl")
  assert.ok(places, "the refusal shows no places")
  assert.deepEqual(pairs(places.parentElement as HTMLElement), [
    ["File", "blocking.toml"],
    ["Setting", "limits.names"],
  ])
  assert.equal(before(textOf(detail), places), true)
  assert.equal(before(places, screen.getByRole("tablist")), true)
})
