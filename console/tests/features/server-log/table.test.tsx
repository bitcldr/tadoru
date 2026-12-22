// The table of the server log, LineTable of features/server-log/table.tsx, rendered on the shared
// table. A page holds 500 lines at most, so the table keeps every row in the DOM. happy-dom lays
// nothing out, so the tests of the phone read the classes of the breakpoint `md` that do the layout
// in a browser. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { createRef } from "react"
import { test, vi } from "vitest"

import { LineTable } from "@/features/server-log/table"
import type { LogLine } from "@/lib/api/logs"

import { english } from "../../helpers.ts"

const words = (key: string) => String(english(key))

const AT = Date.UTC(2026, 10, 20, 12, 4, 31)
const LONG = `request failed ${"x-forwarded-for=192.0.2.10 ".repeat(30)}end`

const LINES: LogLine[] = [
  {
    seq: 3,
    at_ms: AT,
    level: "error",
    target: "tadoru::zones",
    line: "2026-11-20T12:04:31.000000Z ERROR tadoru::zones: the journal of home.arpa could not be written",
  },
  { seq: 2, at_ms: AT - 1000, level: "warn", target: "tadoru::http", line: LONG },
  { seq: 1, at_ms: AT - 2000, level: "info", target: "tadoru", line: "listening on 0.0.0.0:53" },
]

// A page of `count` lines, newest first.
function page(count: number): LogLine[] {
  return Array.from({ length: count }, (_, at) => ({
    seq: count - at,
    at_ms: AT - at * 1000,
    level: "info",
    target: "tadoru",
    line: `line ${count - at}`,
  }))
}

function Lines({
  lines = LINES,
  onOpen = () => undefined,
}: {
  lines?: readonly LogLine[]
  onOpen?: (line: LogLine, opener: HTMLElement) => void
}) {
  return <LineTable lines={lines} range="1h" box={createRef()} run={0} onOpen={onOpen} />
}

const has = (element: Element | null | undefined, name: string) => element?.classList.contains(name) ?? false
const table = () => screen.getByRole("table", { name: words("serverLog.rows") })
// The rows of the body, without the header row.
const bodyRows = () =>
  within(table())
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByRole("columnheader").length === 0)
const cellsOf = (row: HTMLElement | undefined) => {
  assert.ok(row)
  return within(row).getAllByRole("cell")
}
const openerOf = (row: HTMLElement | undefined) => {
  assert.ok(row)
  return within(row).getByRole("button", { name: /^Open the line of / })
}

// A media query of the phone: a phone where `phone` is true.
function screenOf(phone: boolean) {
  return vi.spyOn(window, "matchMedia").mockImplementation(
    (query: string) =>
      ({
        matches: phone,
        media: query,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      }) as unknown as MediaQueryList,
  )
}

test("each line is a row with its time, its level, its source and its message, newest first", () => {
  render(<Lines />)
  assert.deepEqual(
    within(table())
      .getAllByRole("columnheader")
      .map((head) => head.textContent),
    ["serverLog.column.time", "serverLog.column.level", "serverLog.source", "serverLog.column.message"].map(words),
  )
  const rows = bodyRows()
  assert.equal(rows.length, 3)
  // The labels of a phone are in the cells, so the texts end with the values.
  const ends = [
    ["12:04:31", words("serverLog.level.error"), "tadoru::zones", "the journal of home.arpa could not be written"],
    ["12:04:30", words("serverLog.level.warn"), "tadoru::http", "end"],
    ["12:04:29", words("serverLog.level.info"), "tadoru", "listening on 0.0.0.0:53"],
  ]
  for (const [at, values] of ends.entries()) {
    const cells = cellsOf(rows[at])
    assert.equal(cells.length, 4)
    for (const [index, value] of values.entries())
      assert.equal(cells[index]?.textContent?.trim().endsWith(value), true, `${at}: ${value}`)
  }
  // The columns have the time and the level, so the message does not repeat them.
  assert.equal(cellsOf(rows[0])[3]?.textContent?.includes("2026-11-20T"), false)
})

test("a page of 500 lines keeps all 500 rows in the DOM", () => {
  render(<Lines lines={page(500)} />)
  const rows = bodyRows()
  assert.equal(rows.length, 500)
  assert.equal(cellsOf(rows[499])[3]?.textContent?.includes("line 1"), true)
})

// The whole text stays in the page, so the find of the browser reaches it.
test("a long message shows two lines, and its whole text stays in the page", () => {
  render(<Lines />)
  const message = within(cellsOf(bodyRows()[1])[3] as HTMLElement).getByText(/^request failed/)
  assert.equal(has(message, "line-clamp-2"), true)
  assert.equal(message.textContent, LONG)
})

test("the row of an error has a red ground, and no other row has one", () => {
  render(<Lines />)
  assert.deepEqual(
    bodyRows().map((row) => has(row, "bg-crimson/5")),
    [true, false, false],
  )
})

test("a click on a row, and its button of the time, give the line and the button", async () => {
  const user = userEvent.setup()
  const opened: [number, boolean][] = []
  render(<Lines onOpen={(line, opener) => opened.push([line.seq, opener === openerOf(bodyRows()[3 - line.seq])])} />)
  await user.click(cellsOf(bodyRows()[1])[3] as HTMLElement)
  openerOf(bodyRows()[2]).focus()
  await user.keyboard("{Enter}")
  assert.deepEqual(opened, [
    [2, true],
    [1, true],
  ])
})

test("on a phone, the head row hides, and each row has its message under the other values", () => {
  render(<Lines />)
  const head = within(table()).getAllByRole("rowgroup")[0]
  assert.equal(has(head, "max-md:hidden"), true)
  assert.equal(has(table(), "max-md:block"), true)
  const row = bodyRows()[0] as HTMLElement
  for (const name of ["max-md:flex", "max-md:flex-wrap", "max-md:items-baseline"]) {
    assert.equal(has(row, name), true, name)
  }
  const cells = cellsOf(row)
  assert.equal(has(cells[3], "max-md:basis-full"), true)
  assert.deepEqual(
    cells.map((cell) => cell.querySelector(".md\\:hidden")?.textContent?.trim()),
    ["serverLog.column.time", "serverLog.column.level", "serverLog.source", "serverLog.column.message"].map(words),
  )
})

// Between a phone and 1024 px, the message takes the room of the source, which the drawer shows.
test("a narrow window has no column of the source, and a phone keeps its line", () => {
  render(<Lines />)
  const source = cellsOf(bodyRows()[0])[2]
  assert.deepEqual([has(source, "md:max-lg:hidden"), has(source, "max-lg:hidden")], [true, false])
  assert.equal(has(within(table()).getAllByRole("columnheader")[2], "max-lg:hidden"), true)
})

// A phone has no head "Level" with its popup, so there the word of each level opens its meaning, and
// that click does not open the line.
test("on a phone, the word of the level opens its meaning, and on a wide screen it is a word", async () => {
  const level = () => within(cellsOf(bodyRows()[0])[1] as HTMLElement)
  screenOf(false)
  render(<Lines />)
  assert.equal(level().queryAllByRole("button").length, 0)
  cleanup()
  screenOf(true)
  let opens = 0
  render(<Lines onOpen={() => opens++} />)
  const word = level().getByRole("button")
  assert.equal(word.textContent, words("serverLog.level.error"))
  await userEvent.setup().click(word)
  assert.equal(opens, 0)
})

// The table reads the width of the screen once, not once for each row.
test("the table reads the media query of the phone as often for 500 rows as for 3", () => {
  const media = screenOf(false)
  render(<Lines />)
  const few = media.mock.calls.length
  cleanup()
  media.mockClear()
  render(<Lines lines={page(500)} />)
  assert.equal(media.mock.calls.length, few)
  assert.ok(few > 0, "the table does not read the media query")
})

// A poll reads the newest page again, with a new line on top. The rows of the old lines keep their
// keys, so the button of a row keeps the focus.
test("after a poll with a new line on top, the button of a row keeps the focus", () => {
  const view = render(<Lines />)
  const button = openerOf(bodyRows()[1])
  button.focus()
  const newLine: LogLine = { seq: 4, at_ms: AT + 1000, level: "info", target: "tadoru", line: "a new line" }
  view.rerender(<Lines lines={[newLine, ...LINES]} />)
  assert.equal(bodyRows().length, 4)
  assert.equal(cellsOf(bodyRows()[0])[3]?.textContent?.includes("a new line"), true)
  assert.equal(document.activeElement === openerOf(bodyRows()[2]), true, "the button lost the focus")
  assert.equal(document.activeElement === button, true)
})
