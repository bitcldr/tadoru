// The rows of the query log of features/query-log/table.tsx, rendered (UI-12, UI-19, task 14 of
// docs/07-parity/07-audit-fixes.md). A row opens the path panel through a button in its first
// cell. Enter and Space on that button open the panel, a click elsewhere on the row opens it too,
// and the focus comes back to the button when the panel closes. A screen reader hears the name of
// the query in the name of the button, in the wide table and on a phone. The server is a stub of
// fetch that answers 404, so the panel has no devices to read.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { createRef, type ReactNode } from "react"
import { beforeEach, test, vi } from "vitest"

import { QueryTable } from "@/features/query-log/table"
import type { Query } from "@/lib/api/queries"
import { makeQueryClient } from "@/lib/api/query-client"
import { type LogFilters, logSearch, parseFilters } from "@/lib/polling/log-filters"

import { problem, stubFetch } from "../../helpers.ts"

// True to draw the table of a phone.
const screenSize = vi.hoisted(() => ({ phone: false }))

vi.mock("@/hooks/use-mobile", () => ({ useIsMobile: () => screenSize.phone }))
vi.mock("@tanstack/react-router", async (original) => ({
  ...(await original<typeof import("@tanstack/react-router")>()),
  useNavigate: () => () => Promise.resolve(),
}))
vi.mock("@/components/nav/link", () => ({
  NavLink: ({ children, to, className }: { children: ReactNode; to: string; className?: string }) => (
    <a href={to} className={className}>
      {children}
    </a>
  ),
}))
// A viewer sees no button to allow or block the name, so the panel reads no settings.
vi.mock("@/contexts/session", () => ({ useSession: () => ({ identity: { name: "ada", role: "viewer" } }) }))

beforeEach(() => {
  screenSize.phone = false
  // happy-dom lays nothing out, so the virtual table would see a scroll box of no height and draw
  // no row. Each box is 800 by 600 pixels here.
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(800)
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(600)
  const net = stubFetch(() => problem(404, { type: "about:blank", title: "Not Found" }))
  vi.stubGlobal("fetch", net.send)
})

function row(parts: Partial<Query> = {}): Query {
  return {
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
    ...parts,
  }
}

const ROWS: readonly Query[] = [
  row(),
  row({ id: 2, name: "printer.home.arpa", at: Date.UTC(2026, 10, 20, 12, 3, 0) }),
  row({ id: 3, name: null, at: Date.UTC(2026, 10, 20, 12, 2, 0) }),
]

const FILTERS: LogFilters = parseFilters(logSearch({}))

function mount(rows: readonly Query[] = ROWS) {
  const client = makeQueryClient()
  return render(
    <QueryClientProvider client={client}>
      <QueryTable
        rows={rows}
        state={null}
        box={createRef<HTMLDivElement>()}
        filters={FILTERS}
        refusals={{ device: null, name: null }}
        focus={{ head: null, onFocused: () => undefined, onMove: () => undefined }}
        onSort={() => undefined}
      />
    </QueryClientProvider>,
  )
}

const opener = (name: string) => screen.findByRole("button", { name: new RegExp(`the answer to ${name}$`) })
const panel = () => screen.findByRole("dialog", { name: "Path of this answer" })

// Tab from the start of the page until the focus is on the button.
async function tabTo(user: ReturnType<typeof userEvent.setup>, button: HTMLElement) {
  for (let step = 0; step < 40 && document.activeElement !== button; step++) await user.tab()
  assert.ok(document.activeElement === button, "Tab never reached the button of the row")
}

test("the head of each column holds its filter or its sort, and the column that sorts says so", async () => {
  mount()
  await opener("example.com")
  const heads = screen.getAllByRole("columnheader")
  // Each head holds one control: a button that sorts Time and Time taken, and the filter of each
  // of the five others, a combobox of its choices or a button that opens its field.
  const controls = heads.map((head) => [
    ...within(head).queryAllByRole("button"),
    ...within(head).queryAllByRole("combobox"),
  ])
  assert.deepEqual(
    controls.map((found) => found.length),
    [1, 1, 1, 1, 1, 1, 1],
  )
  // A filter opens its choices or its field, so it says whether it is open. A sort opens nothing.
  assert.deepEqual(
    controls.map(([control]) => [
      control?.getAttribute("role") ?? "button",
      control?.textContent,
      control?.hasAttribute("aria-expanded"),
    ]),
    [
      ["button", "Time", false],
      ["combobox", "Device", true],
      ["button", "Name", true],
      ["combobox", "Type", true],
      ["combobox", "Result", true],
      ["combobox", "Code", true],
      ["button", "Time taken", false],
    ],
  )
  assert.deepEqual(
    heads.map((head) => head.getAttribute("aria-sort")),
    ["descending", null, null, null, null, null, null],
  )
})

test("the first cell of a row holds a button whose name says what it opens, for which name", async () => {
  mount()
  const button = await opener("example.com")
  const cell = button.closest("td")
  assert.ok(cell, "the button is not in a cell")
  assert.equal(cell.cellIndex, 0, "the button is not in the first cell")
  // The name starts with the time that the cell shows, then says what the button does.
  assert.match(button.textContent ?? "", /^12:04:31 Show the path of the answer to example\.com$/)
  // A row whose name the privacy settings hide still says what its button does.
  assert.ok(await screen.findByRole("button", { name: /Show the path of this answer$/ }))
})

test("a row is not a stop of the keyboard of its own: its button is", async () => {
  mount()
  const button = await opener("example.com")
  const line = button.closest("tr")
  assert.ok(line)
  assert.equal(line.hasAttribute("tabindex"), false, "the row is still a stop of the keyboard")
  assert.equal(screen.getAllByRole("button", { name: /Show the path/ }).length, ROWS.length)
})

test("Enter on the button opens the path panel, and Escape gives the focus back to it", async () => {
  const user = userEvent.setup()
  mount()
  const button = await opener("printer.home.arpa")
  await tabTo(user, button)
  await user.keyboard("{Enter}")
  const dialog = await panel()
  assert.match(dialog.textContent ?? "", /printer\.home\.arpa/)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.ok(screen.queryByRole("dialog") === null, "the path panel is still open"))
  await waitFor(() => assert.ok(document.activeElement === button, "the focus is not back on the button"))
})

test("Space on the button opens the path panel of its row", async () => {
  const user = userEvent.setup()
  mount()
  const button = await opener("example.com")
  await tabTo(user, button)
  await user.keyboard(" ")
  const dialog = await panel()
  assert.match(dialog.textContent ?? "", /example\.com/)
  assert.doesNotMatch(dialog.textContent ?? "", /printer\.home\.arpa/)
})

test("a click on another cell of the row opens the panel, and the focus comes back to the button", async () => {
  const user = userEvent.setup()
  mount()
  const button = await opener("printer.home.arpa")
  await user.click(screen.getByTitle("printer.home.arpa"))
  const dialog = await panel()
  assert.match(dialog.textContent ?? "", /printer\.home\.arpa/)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.ok(screen.queryByRole("dialog") === null, "the path panel is still open"))
  await waitFor(() => assert.ok(document.activeElement === button, "the focus is not back on the button"))
})

test("on a phone, the one cell of a row is the button, and its name holds the row and the query", async () => {
  screenSize.phone = true
  const user = userEvent.setup()
  mount()
  const button = await opener("example.com")
  assert.equal(button.closest("td")?.cellIndex, 0)
  const text = button.textContent ?? ""
  assert.match(text, /^example\.com/, "the button does not start with the name of the row")
  assert.match(text, /laptop/, "the device of the row is not in the button")
  await tabTo(user, button)
  await user.keyboard(" ")
  assert.match((await panel()).textContent ?? "", /example\.com/)
})
