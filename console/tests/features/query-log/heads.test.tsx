// The filters in the head of the table of the query log, ColumnHead and PhoneHeads of
// features/query-log/heads.tsx in QueryTable of features/query-log/table.tsx, rendered. Each column
// that does not sort holds its filter in its head, and a phone, which has no head, has the same
// five filters over the rows. A filtered head has a dot and says so in its name. A filter opens on
// a click alone. The list of Result says what each word means, and the path panel says beside the
// result of a row what it means. The page around the table is in page.test.tsx. The rules are pure
// functions of features/query-log/choices.ts, with their tests in choices.test.ts. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { createRef, type ReactNode } from "react"
import { beforeEach, test, vi } from "vitest"

import { RESULT_INFO_KEYS, RESULT_KEYS } from "@/features/query-log/choices"
import { QueryTable } from "@/features/query-log/table"
import i18n from "@/i18n"
import type { Query } from "@/lib/api/queries"
import { makeQueryClient } from "@/lib/api/query-client"
import { LOG_RESULTS, type LogFilters, logSearch, parseFilters } from "@/lib/polling/log-filters"
import { resultInfoKey, resultOf } from "@/lib/query-rows"

import { problem, stubFetch } from "../../helpers.ts"

// True to draw the table of a phone. moves keeps the query string of each move of a head.
const screenSize = vi.hoisted(() => ({ phone: false }))
const moves = vi.hoisted((): Record<string, unknown>[] => [])

vi.mock("@/hooks/use-mobile", () => ({ useIsMobile: () => screenSize.phone }))
vi.mock("@tanstack/react-router", async (original) => ({
  ...(await original<typeof import("@tanstack/react-router")>()),
  useNavigate: () => (options: { search?: Record<string, unknown> }) => {
    moves.push(options.search ?? {})
    return Promise.resolve()
  },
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

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

beforeEach(() => {
  screenSize.phone = false
  moves.length = 0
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

const filtersOf = (search: Record<string, string> = {}): LogFilters => parseFilters(logSearch(search))

function mount({
  rows = [row()],
  filters = filtersOf(),
  state = null,
}: { rows?: readonly Query[]; filters?: LogFilters; state?: ReactNode } = {}) {
  const client = makeQueryClient()
  const onMove: string[] = []
  const view = render(
    <QueryClientProvider client={client}>
      <QueryTable
        rows={rows}
        state={state}
        box={createRef<HTMLDivElement>()}
        filters={filters}
        refusals={{ device: null, name: null }}
        focus={{ head: null, onFocused: () => undefined, onMove: (head) => onMove.push(head) }}
        onSort={() => undefined}
      />
    </QueryClientProvider>,
  )
  return { ...view, onMove }
}

// The words of each filter on its button, in the order of the columns.
const HEAD_LABELS = ["queries.device", "queries.name", "queries.type", "queries.resultLabel", "queries.codeShort"]

// The control of a filter by its name, a button or a combobox.
const head = (name: string) =>
  screen.queryByRole("combobox", { name }) ?? screen.getByRole("button", { name, expanded: false })

// Whether the control has the dot of a filter that holds a value.
const dotted = (control: HTMLElement) =>
  control.querySelector('span[aria-hidden="true"].bg-foreground.size-1\\.5.shrink-0.rounded-full') !== null

test("a phone has no head, so the five filters stand over the rows in the order of the columns", async () => {
  screenSize.phone = true
  mount()
  const group = await screen.findByRole("group", { name: words("queries.head.label") })
  assert.equal(screen.queryAllByRole("columnheader").length, 0, "the phone table has a head")
  const controls = [...group.querySelectorAll("button")]
  assert.deepEqual(
    controls.map((control) => control.textContent),
    HEAD_LABELS.map((key) => words(key)),
  )
  // Each is a small outline button, not the look of a head.
  for (const control of controls) assert.ok(control.className.includes("border"), control.textContent ?? "")
  // The filters stand before the rows.
  const table = document.querySelector("table")
  assert.ok(table && group.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING)
})

test("a filtered head has a dot, and its name says filtered", async () => {
  mount({
    filters: filtersOf({
      device: "192.168.1.20",
      name: "exam",
      type: "AAAA",
      result: "blocked",
      code: "NXDOMAIN",
    }),
  })
  await screen.findAllByRole("columnheader")
  // Code names its filter by the whole words "Response code".
  const names = ["queries.device", "queries.name", "queries.type", "queries.resultLabel", "queries.code"]
  for (const name of names) {
    const control = head(words("queries.head.filtered", { name: words(name) }))
    assert.equal(dotted(control), true, `${name} has no dot`)
  }
})

test("a head with no filter has no dot, and its name is the name of its filter", async () => {
  mount()
  await screen.findAllByRole("columnheader")
  for (const name of ["queries.device", "queries.name", "queries.type", "queries.resultLabel", "queries.code"]) {
    assert.equal(dotted(head(words(name))), false, `${name} has a dot`)
  }
})

test("no filter of a head opens on a resting pointer", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  mount()
  await screen.findAllByRole("columnheader")
  for (const name of ["queries.device", "queries.name", "queries.type", "queries.resultLabel", "queries.code"]) {
    await user.hover(head(words(name)))
    await act(() => vi.advanceTimersByTimeAsync(10_000))
    const open = screen.queryByRole("listbox") !== null || screen.queryByRole("dialog") !== null
    assert.equal(open, false, `${name} opened on a resting pointer`)
    await user.unhover(head(words(name)))
  }
  vi.useRealTimers()
})

test("a click on a head of a choice opens its list with its search box, and Enter picks the first match", async () => {
  const user = userEvent.setup()
  const { onMove } = mount()
  await user.click(head(words("queries.type")))
  const list = await screen.findByRole("listbox")
  const popup = list.closest('[data-slot="combobox-content"]')
  assert.ok(popup, "the list has no popup")
  // The search box is inside the list, with the words of the choice box.
  const search = within(popup as HTMLElement).getByRole("combobox", { name: words("queries.type") })
  assert.equal(search.getAttribute("placeholder"), words("forms.choice.search"))
  assert.equal(screen.getAllByRole("option")[0]?.textContent, words("queries.typeAny"))
  await user.type(search, "zzzz")
  await waitFor(() => assert.ok(popup.textContent?.includes(words("forms.choice.none"))))
  await user.clear(search)
  await user.type(search, "AAAA")
  await user.keyboard("{Enter}")
  await waitFor(() => assert.equal(moves.length, 1))
  assert.equal(moves[0]?.type, "AAAA")
  assert.deepEqual(onMove, ["type"])
})

test("a click on the head Name opens its field, with no box, and a line that says what the text finds", async () => {
  const user = userEvent.setup()
  const { onMove } = mount()
  await user.click(head(words("queries.name")))
  const dialog = await screen.findByRole("dialog")
  assert.equal(within(dialog).queryAllByRole("checkbox").length, 0)
  const field = within(dialog).getByRole("textbox", { name: words("queries.name") })
  const help = document.getElementById(field.getAttribute("aria-describedby") ?? "")
  assert.equal(help?.textContent, words("queries.nameHelp"))
  await user.type(field, "exam{Enter}")
  await waitFor(() => assert.equal(moves.length, 1))
  assert.equal(moves[0]?.name, "exam")
  assert.deepEqual(onMove, ["name"])
})

test("Enter in the field of the head Device with no entry picked applies the typed address", async () => {
  const user = userEvent.setup()
  const { onMove } = mount()
  await user.click(head(words("queries.device")))
  await user.type(await screen.findByPlaceholderText(words("queries.deviceAny")), "192.168.1.20{Enter}")
  await waitFor(() => assert.equal(moves.length, 1))
  assert.equal(moves[0]?.device, "192.168.1.20")
  assert.deepEqual(onMove, ["device"])
  await waitFor(() => assert.ok(screen.queryByRole("listbox") === null, "the list of Device is still open"))
})

test("the list of the head Result gives the meaning of each word", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(head(words("queries.resultLabel")))
  await screen.findByRole("listbox")
  const options = screen.getAllByRole("option")
  // Any comes first, with no meaning under it.
  assert.equal(options[0]?.textContent, words("queries.resultAny"))
  assert.deepEqual(
    options.slice(1).map((option) => [...(option.firstElementChild?.children ?? [])].map((part) => part.textContent)),
    LOG_RESULTS.map((result) => [words(RESULT_KEYS[result]), words(RESULT_INFO_KEYS[result])]),
  )
  for (const option of options.slice(1)) {
    assert.equal(option.firstElementChild?.children[1]?.className, "text-muted-foreground text-xs")
  }
})

test("each row names its response code in the column Code, after Result and before Time taken", async () => {
  mount({ rows: [row({ rcode: 3, answers: 0 })] })
  const heads = await screen.findAllByRole("columnheader")
  assert.deepEqual(
    heads.map((each) => each.textContent),
    ["Time", "Device", "Name", "Type", "Result", words("queries.codeShort"), "Time taken"],
  )
  const code = heads[5]
  assert.ok(code?.className.split(" ").includes("w-28"), code?.className ?? "no head Code")
  // Result has one head, so its head takes its name from its button, as the others do.
  assert.equal(heads[4]?.hasAttribute("aria-label"), false)
  const opener = screen.getByRole("button", { name: /the answer to example\.com$/ })
  const cells = [...(opener.closest("tr")?.children ?? [])]
  assert.equal(cells[5]?.textContent, "NXDOMAIN")
  assert.ok(cells[5]?.className.split(" ").includes("font-mono"), cells[5]?.className ?? "no cell Code")
})

test("the table draws a state in one row under its head, across every column", async () => {
  mount({ rows: [], state: <p>Nothing here</p> })
  const text = await screen.findByText("Nothing here")
  const cell = text.closest("td")
  assert.ok(cell, "the state is not in a cell")
  assert.equal(cell.colSpan, 7)
  assert.equal(cell.className, "p-3")
  assert.equal(cell.closest("tbody") !== null, true, "the state is not under the head")
  // The head with its filters still shows, so a filter that leaves no row can change again.
  assert.equal(screen.getAllByRole("columnheader").length, 7)
})

test("on a phone, a state stands under the five filters", async () => {
  screenSize.phone = true
  mount({ rows: [], state: <p>Nothing here</p> })
  const group = await screen.findByRole("group", { name: words("queries.head.label") })
  const text = screen.getByText("Nothing here")
  assert.ok(group.compareDocumentPosition(text) & Node.DOCUMENT_POSITION_FOLLOWING)
})

test("the path panel says what the result of its row means, beside the result", async () => {
  const user = userEvent.setup()
  const blocked = row({ policy: "applied", source: "blocked", rcode: 0, answers: 1 })
  mount({ rows: [blocked] })
  await user.click(await screen.findByRole("button", { name: /the answer to example\.com$/ }))
  const dialog = await screen.findByRole("dialog", { name: "Path of this answer" })
  const term = within(dialog)
    .getAllByRole("term")
    .find((each) => each.textContent === words("queries.resultLabel"))
  assert.ok(term, "the panel names no result")
  const result = term.nextElementSibling
  const meaning = result?.nextElementSibling
  assert.equal(result?.tagName, "DD")
  assert.equal(meaning?.tagName, "DD")
  assert.equal(meaning?.textContent, words(resultInfoKey(resultOf(blocked))))
})
