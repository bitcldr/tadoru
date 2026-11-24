// The query log, QueryLog of features/query-log/page.tsx, rendered with its filters, its table and
// its poll bar. The bar holds Blocking and Group alone, as choice boxes, and the filters of the
// columns sit in the head of the table. A pick in a head mounts a new panel, and that head takes
// the focus once in it. A refused text, of the page or of the server, shows its error in the place
// of the rows under the head, and its field names it. A read that got no place shows the words of
// the page. The heads alone are in heads.test.tsx. Each assert compares a text, a number or a
// boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { QueryLog } from "@/features/query-log/page"
import i18n from "@/i18n"
import type { Queries, Query } from "@/lib/api/queries"

import { json, problem } from "../../helpers.ts"
import { type Answer, callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

beforeEach(() => {
  // happy-dom lays nothing out, so the virtual table would see a scroll box of no height and draw
  // no row. Each box is 800 by 600 pixels here.
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(800)
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(600)
})

const ROW: Query = {
  at: Date.UTC(2026, 10, 20, 12, 4, 31),
  id: 1,
  kind: "query",
  name: "example.com",
  qtype: 1,
  rcode: 0,
  answers: 2,
  elapsed_us: 14_213,
  source: "forwarded",
  policy: "applied",
  client: "192.168.1.20",
  client_name: "laptop",
  extended_errors: [],
}

function page(rows: readonly Query[]): Queries {
  return {
    after: "a1",
    before: null,
    caught_up: true,
    dropped_in_range: 0,
    limit: 50,
    order: "desc",
    rows: [...rows],
    sort: "time",
    unreadable: 0,
  }
}

// The server answers each read of the log with logAnswer, and no other read.
function playLog(logAnswer: (request: Request) => Response | Promise<Response>) {
  const answer: Answer = (request, path) => (path === "/api/queries" ? logAnswer(request) : undefined)
  return serve(answer)
}

function mount(at = "/queries/") {
  return renderPage(QueryLog, { route: "queries", at })
}

const BUSY = { type: "/problems/busy", title: "Too Many Requests", detail: "two reads run" }

// The table, and the controls outside it.
const table = () => {
  const found = document.querySelector("table")
  assert.ok(found, "the page has no table")
  return found
}
const outsideTable = (role: "combobox" | "button") =>
  screen.queryAllByRole(role).filter((control) => !table().contains(control))

// The control of a head by its name, a combobox of a choice or the button of Name.
const head = (name: string) =>
  within(table()).queryByRole("combobox", { name }) ?? within(table()).getByRole("button", { name })

const shownSearch = (router: ReturnType<typeof mount>["router"]) =>
  router.state.location.search as Record<string, unknown>

test("the bar holds no filter of a column, and Blocking and Group are choice boxes with Any first", async () => {
  const user = userEvent.setup()
  playLog(() => json(page([])))
  mount("/queries/?group=lab")
  // A page with no row shows its state in the table, under the head.
  const empty = await screen.findByText(words("queries.empty"))
  assert.ok(table().contains(empty), "the state of no row is outside the table")
  const names = outsideTable("combobox").map((control) => control.getAttribute("aria-label") ?? control.id)
  for (const key of ["queries.type", "queries.resultLabel", "queries.code", "queries.device", "queries.name"]) {
    for (const role of ["combobox", "button"] as const) {
      assert.ok(
        !outsideTable(role).some((control) => control.textContent === words(key)),
        `the bar holds the filter ${key}`,
      )
    }
  }
  assert.equal(names.length, 2, "the bar holds more than two choice boxes")
  assert.equal(document.querySelectorAll("select").length, 0, "the page draws a native select")
  await user.click(screen.getByRole("combobox", { name: words("queries.policyLabel") }))
  await screen.findByRole("listbox")
  assert.equal(screen.getAllByRole("option")[0]?.textContent, words("queries.policyAny"))
  await user.keyboard("{Escape}")
  await waitFor(() => assert.ok(screen.queryByRole("listbox") === null, "the list of Blocking is still open"))
  await user.click(screen.getByRole("combobox", { name: words("queries.group") }))
  await screen.findByRole("listbox")
  const options = screen.getAllByRole("option")
  assert.deepEqual(
    options.map((option) => option.textContent),
    [words("queries.groupAny"), "lab"],
  )
  assert.ok(options[1]?.className.split(" ").includes("font-mono"), "a group is not in the mono face")
})

test("the head of a move takes the focus once in the new panel", async () => {
  const user = userEvent.setup()
  playLog(() => json(page([ROW])))
  const { router } = mount()
  await screen.findByRole("button", { name: /the answer to example\.com$/ })
  // A pick in the head Type.
  await user.click(head(words("queries.type")))
  const popup = (await screen.findByRole("listbox")).closest<HTMLElement>('[data-slot="combobox-content"]')
  assert.ok(popup, "the list of Type has no popup")
  await user.type(within(popup).getByRole("combobox", { name: words("queries.type") }), "AAAA{Enter}")
  await waitFor(() => assert.equal(shownSearch(router).type, "AAAA"))
  const type = words("queries.head.filtered", { name: words("queries.type") })
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-label"), type))
  // An Apply in the head Name.
  await user.click(head(words("queries.name")))
  await user.type(await screen.findByRole("textbox", { name: words("queries.name") }), "exam{Enter}")
  await waitFor(() => assert.equal(shownSearch(router).name, "exam"))
  const name = words("queries.head.filtered", { name: words("queries.name") })
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-label"), name))
  // A pick in the bar mounts a new panel too, and no head takes the focus there: the focus was
  // taken once.
  const blocking = screen.getByRole("combobox", { name: words("queries.policyLabel") })
  await user.click(blocking)
  await user.click((await screen.findAllByRole("option"))[1] as HTMLElement)
  await waitFor(() => assert.notEqual(shownSearch(router).policy, undefined))
  await waitFor(() => assert.ok(document.activeElement === blocking, "the focus left the box of Blocking"))
  assert.equal(document.activeElement?.getAttribute("aria-label") === name, false)
})

test("a refused device shows its error under the head, reads nothing, and its field names it", async () => {
  const user = userEvent.setup()
  const net = playLog(() => json(page([ROW])))
  mount("/queries/?device=nope")
  const error = await screen.findByText(words("queries.deviceInvalid"))
  assert.ok(error.closest("td") !== null && table().contains(error), "the error is not in the place of the rows")
  assert.equal(screen.getAllByRole("columnheader").length, 7, "the refused table has no head")
  assert.equal(callsTo(net.calls, "GET", "/api/queries").length, 0)
  const device = words("queries.head.filtered", { name: words("queries.device") })
  await user.click(head(device))
  const field = await screen.findByRole("combobox", { name: words("queries.device") })
  assert.equal((field as HTMLInputElement).value, "nope")
  assert.equal(document.getElementById(field.getAttribute("aria-describedby") ?? "")?.textContent, error.textContent)
  // A close with no pick and no Apply drops the typed text, so the next open shows the applied
  // device.
  await user.type(field, "-more")
  await user.keyboard("{Escape}")
  await waitFor(() => assert.ok(screen.queryByRole("listbox") === null, "the list of Device is still open"))
  await user.click(head(device))
  const again = await screen.findByRole("combobox", { name: words("queries.device") })
  assert.equal((again as HTMLInputElement).value, "nope")
  // An address that the page takes mounts the panel that reads, and the head Device takes the
  // focus there too.
  await user.clear(again)
  await user.type(again, "192.168.1.20")
  await user.click(screen.getByRole("button", { name: words("queries.deviceApply") }))
  await screen.findByRole("button", { name: /the answer to example\.com$/ })
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-label"), device))
  assert.equal(callsTo(net.calls, "GET", "/api/queries").length > 0, true)
})

test("a move to a refused device gives the focus to the head Device of the refused table", async () => {
  const user = userEvent.setup()
  playLog(() => json(page([ROW])))
  const { router } = mount()
  await screen.findByRole("button", { name: /the answer to example\.com$/ })
  await user.click(head(words("queries.device")))
  await user.type(await screen.findByPlaceholderText(words("queries.deviceAny")), "nope")
  await user.click(screen.getByRole("button", { name: words("queries.deviceApply") }))
  await waitFor(() => assert.equal(shownSearch(router).device, "nope"))
  await screen.findByText(words("queries.deviceInvalid"))
  const device = words("queries.head.filtered", { name: words("queries.device") })
  await waitFor(() => assert.equal(document.activeElement?.getAttribute("aria-label"), device))
})

test("a close of the head Name with no Apply drops the typed text", async () => {
  const user = userEvent.setup()
  playLog(() => json(page([ROW])))
  mount("/queries/?name=exam")
  const name = words("queries.head.filtered", { name: words("queries.name") })
  await screen.findByRole("button", { name: /the answer to example\.com$/ })
  await user.click(head(name))
  const field = await screen.findByRole("textbox", { name: words("queries.name") })
  await user.type(field, "ple")
  await user.keyboard("{Escape}")
  await waitFor(() => assert.ok(screen.queryByRole("dialog") === null, "the field of Name is still open"))
  await user.click(head(name))
  assert.equal(
    ((await screen.findByRole("textbox", { name: words("queries.name") })) as HTMLInputElement).value,
    "exam",
  )
})

test("a 400 of a read with a part of a name shows the words of the server under the head, and the field names them", async () => {
  const user = userEvent.setup()
  playLog(() => problem(400, { type: "/problems/bad-request", title: "Bad Request", detail: "the part is too short" }))
  mount("/queries/?name=ex")
  const error = await screen.findByText(/the part is too short/)
  assert.ok(error.closest("td") !== null && table().contains(error), "the refusal is not in the place of the rows")
  await user.click(head(words("queries.head.filtered", { name: words("queries.name") })))
  const field = await screen.findByRole("textbox", { name: words("queries.name") })
  const described = (field.getAttribute("aria-describedby") ?? "").split(" ")
  assert.equal(described.length, 2)
  assert.equal(document.getElementById(described[1] ?? "")?.textContent, error.textContent)
})

test("a read that got no place gets the words of the page in the place of the rows", async () => {
  playLog(() => problem(429, BUSY))
  mount()
  // The first busy reads once more after a second, and the second shows.
  const words_ = await screen.findByText(words("queries.busy"), undefined, { timeout: 10_000 })
  assert.ok(table().contains(words_), "the words of a busy read are outside the table")
  assert.equal(document.body.textContent?.includes("two reads run"), false, "the words of the server show")
})

test("a poll that got no place gets the words of the page in the poll bar", async () => {
  const user = userEvent.setup()
  let reads = 0
  playLog(() => (reads++ === 0 ? json(page([ROW])) : problem(429, BUSY)))
  mount()
  await screen.findByRole("button", { name: /the answer to example\.com$/ })
  await user.click(screen.getByRole("button", { name: words("poll.now") }))
  const alert = await screen.findByText(words("poll.failed", { message: words("queries.busy") }), undefined, {
    timeout: 10_000,
  })
  assert.equal(table().contains(alert), false, "the failure of the poll is in the table")
  // The rows stay.
  assert.ok(screen.getByRole("button", { name: /the answer to example\.com$/ }))
})
