// The table of the server log, LineTable of features/server-log/table.tsx, rendered on the shared
// table. A page holds 500 lines at most, so the table keeps every row in the DOM, and the rows
// wrap. happy-dom lays nothing out, so the tests of the phone read the classes of the breakpoint
// `md` that do the layout in a browser. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { cleanup, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { createRef, useState } from "react"
import { test, vi } from "vitest"

import { LineTable } from "@/features/server-log/table"
import type { LogLine } from "@/lib/api/logs"

import { english } from "../../helpers.ts"

const words = (key: string) => String(english(key))

const AT = Date.UTC(2026, 10, 20, 12, 4, 31)
const LONG = `request failed ${"x-forwarded-for=192.0.2.10 ".repeat(30)}end`

const LINES: LogLine[] = [
  { seq: 3, at_ms: AT, level: "error", target: "tadoru::zones", line: "the journal of home.arpa could not be written" },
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

// The table with the fold of the page: a click on "Show the whole line" unfolds its row.
function Lines({ lines = LINES }: { lines?: readonly LogLine[] }) {
  const [open, setOpen] = useState<ReadonlySet<number>>(() => new Set())
  const onFold = (seq: number, unfold: boolean) =>
    setOpen((was) => {
      const next = new Set(was)
      if (unfold) next.add(seq)
      else next.delete(seq)
      return next
    })
  return <LineTable lines={lines} range="1h" box={createRef()} run={0} fold={{ open, onFold }} />
}

const has = (element: Element | null | undefined, name: string) => element?.classList.contains(name) ?? false
const table = () => screen.getByRole("table", { name: words("serverLog.rows") })
// The rows of the body, without the header row.
const bodyRows = () =>
  within(table())
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByRole("columnheader").length === 0)
const rowOf = (text: string) => {
  const row = bodyRows().find((each) => each.textContent?.includes(text))
  assert.ok(row, text)
  return row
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

test("each line is a row with its time, its level and its text, newest first", () => {
  render(<Lines />)
  const heads = within(table()).getAllByRole("columnheader")
  assert.deepEqual(
    heads.map((head) => head.textContent),
    [words("serverLog.column.time"), words("serverLog.column.level"), words("serverLog.column.line")],
  )
  const rows = bodyRows()
  assert.equal(rows.length, 3)
  const cells = rows.map((row) => within(row).getAllByRole("cell"))
  assert.deepEqual(
    cells.map((row) => row.length),
    [3, 3, 3],
  )
  // The labels of a phone are in the cells, so the texts end with the values.
  assert.deepEqual(
    cells.map((row) => row[0]?.textContent?.endsWith("12:04:31") ?? false),
    [true, false, false],
  )
  assert.deepEqual(
    cells.map((row) => row[1]?.textContent),
    [
      `${words("serverLog.column.level")} ${words("serverLog.level.error")}`,
      `${words("serverLog.column.level")} ${words("serverLog.level.warn")}`,
      `${words("serverLog.column.level")} ${words("serverLog.level.info")}`,
    ],
  )
  assert.equal(cells[0]?.[2]?.textContent?.includes("the journal of home.arpa could not be written"), true)
  assert.equal(cells[2]?.[2]?.textContent?.includes("listening on 0.0.0.0:53"), true)
})

test("a page of 500 lines keeps all 500 rows in the DOM", () => {
  render(<Lines lines={page(500)} />)
  const rows = bodyRows()
  assert.equal(rows.length, 500)
  assert.equal(
    within(rows[499] as HTMLElement)
      .getAllByRole("cell")[2]
      ?.textContent?.includes("line 1"),
    true,
  )
})

// A line of text wraps, so a row has no fixed height, and each cell starts at the top of its row.
test("the rows wrap: the line breaks inside its cell, and the rows have no fixed height", () => {
  render(<Lines />)
  assert.equal(has(table(), "table-fixed"), true)
  for (const row of bodyRows()) {
    assert.equal(has(row, "align-top"), true)
    assert.equal(
      [...row.classList].some((name) => /^h-/.test(name)),
      false,
      "a row has a height",
    )
  }
  const text = within(bodyRows()[2] as HTMLElement).getByText("listening on 0.0.0.0:53")
  for (const name of ["whitespace-pre-wrap", "[overflow-wrap:anywhere]", "font-mono"]) {
    assert.equal(has(text, name), true, name)
  }
  // A row of one line is 36 px high: the padding of 8 px above and below a line of 20 px.
  const cell = within(bodyRows()[0] as HTMLElement).getAllByRole("cell")[0]
  assert.equal(has(cell, "py-2"), true)
})

test("on a phone, the head row hides, and each row has two lines with the labels", () => {
  render(<Lines />)
  const head = within(table()).getAllByRole("rowgroup")[0]
  assert.equal(has(head, "max-md:hidden"), true)
  assert.equal(has(table(), "max-md:block"), true)
  const row = bodyRows()[0] as HTMLElement
  for (const name of ["max-md:flex", "max-md:flex-wrap", "max-md:items-baseline", "max-md:py-2"]) {
    assert.equal(has(row, name), true, name)
  }
  const [time, level, line] = within(row).getAllByRole("cell")
  assert.deepEqual([has(time, "max-md:text-xs"), has(level, "max-md:text-xs")], [true, true])
  // The line takes the full width of the row, under the time and the level.
  assert.equal(has(line, "max-md:basis-full"), true)
  const labels = [time, level, line].map((cell) => cell?.querySelector(".md\\:hidden")?.textContent?.trim())
  assert.deepEqual(labels, [
    words("serverLog.column.time"),
    words("serverLog.column.level"),
    words("serverLog.column.line"),
  ])
  // The phone table has no head row, so no label is hidden from a screen reader.
  assert.equal(row.querySelectorAll("[aria-hidden='true']").length, 0)
})

// A phone has no head "Level" with its popup, so there the word of each level opens its meaning.
test("on a phone, the word of the level opens its meaning, and on a wide screen it is a word", () => {
  const level = () => within(within(bodyRows()[0] as HTMLElement).getAllByRole("cell")[1] as HTMLElement)
  screenOf(false)
  render(<Lines />)
  assert.equal(level().queryAllByRole("button").length, 0)
  cleanup()
  screenOf(true)
  render(<Lines />)
  assert.equal(level().getByRole("button").textContent, words("serverLog.level.error"))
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
// keys, so an unfolded row stays unfolded, and its button keeps the focus.
test("after a poll with a new line on top, an unfolded row keeps its fold and its focus", async () => {
  const user = userEvent.setup()
  const view = render(<Lines />)
  const long = () => rowOf("request failed")
  await user.click(within(long()).getByRole("button", { name: words("serverLog.whole") }))
  const less = within(long()).getByRole("button", { name: words("serverLog.less") })
  less.focus()
  const newLine: LogLine = { seq: 4, at_ms: AT + 1000, level: "info", target: "tadoru", line: "a new line" }
  view.rerender(<Lines lines={[newLine, ...LINES]} />)
  assert.equal(bodyRows().length, 4)
  assert.equal(
    within(bodyRows()[0] as HTMLElement)
      .getAllByRole("cell")[2]
      ?.textContent?.includes("a new line"),
    true,
  )
  const after = within(long()).getByRole("button", { name: words("serverLog.less") })
  assert.equal(after.getAttribute("aria-expanded"), "true")
  assert.equal(document.activeElement === after, true, "the button of the fold lost the focus")
})

// The fold of a row changes the state of the page. The cells stay mounted, so the button of the
// fold keeps its focus, and the other rows keep theirs.
test("a long line unfolds and folds again, and its button keeps the focus", async () => {
  const user = userEvent.setup()
  render(<Lines />)
  const row = () => bodyRows()[1] as HTMLElement
  const whole = within(row()).getByRole("button", { name: words("serverLog.whole") })
  assert.equal(whole.getAttribute("aria-expanded"), "false")
  await user.click(whole)
  const less = within(row()).getByRole("button", { name: words("serverLog.less") })
  assert.equal(less.getAttribute("aria-expanded"), "true")
  assert.equal(document.activeElement === less, true, "the button of the fold lost the focus")
  await user.click(less)
  assert.equal(within(row()).getByRole("button", { name: words("serverLog.whole") }) === document.activeElement, true)
  // A short line has no fold.
  assert.equal(
    within(bodyRows()[0] as HTMLElement).queryAllByRole("button", { name: words("serverLog.whole") }).length,
    0,
  )
})
