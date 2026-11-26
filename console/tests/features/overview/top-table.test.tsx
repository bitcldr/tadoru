// The top lists of features/overview/top-table.tsx on DataTable, rendered. Each list is a table
// that the title of its panel names. The key of a row is cut at the end of its cell, so the
// text of the key gives its full text in its title: the name, or a device with its address.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { BlockedTable, TopTable } from "@/features/overview/top-table"
import type { TopRow } from "@/lib/top-rows"

import { english } from "../../helpers.ts"

vi.mock("@/components/nav/link", () => ({
  NavLink: ({ children, className }: { children: ReactNode; className?: string }) => (
    <a href="/queries/" className={className}>
      {children}
    </a>
  ),
}))

const RETRY = { onRetry: () => undefined, busy: false }

const TOP: TopRow[] = [
  { key: "a-very-long-name.cdn.provider.example.net", queries: 1204, blocked: 0 },
  { key: "192.0.2.10", queries: 820, blocked: 400 },
]

// The title of the key of each row, and the texts of its other cells.
function rows(table: HTMLElement) {
  return within(table)
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByRole("cell").length > 0)
    .map((row) => {
      const [key, ...rest] = within(row).getAllByRole("cell")
      return [key?.querySelector("[title]")?.getAttribute("title") ?? null, ...rest.map((cell) => cell.textContent)]
    })
}

test("a top list of names is a table that its panel names, and each key gives its full text", () => {
  render(
    <TopTable
      title="Top names"
      list="names"
      panel={{ data: TOP, problem: null }}
      notes={[]}
      range="24h"
      retry={RETRY}
    />,
  )
  const table = screen.getByRole("table", { name: "Top names" })
  assert.deepEqual(
    within(table)
      .getAllByRole("columnheader")
      .map((head) => head.textContent),
    ["Name", "Queries", "Blocked"],
  )
  assert.deepEqual(rows(table), [
    ["a-very-long-name.cdn.provider.example.net", "1,204", "0.0%"],
    ["192.0.2.10", "820", "48.8%"],
  ])
})

test("a device that clients.toml names gives its name and its address in the title of its key", () => {
  render(
    <TopTable
      title="Top devices"
      list="devices"
      deviceNames={(address) => (address === "192.0.2.10" ? "laptop" : null)}
      panel={{ data: TOP, problem: null }}
      notes={[]}
      range="24h"
      retry={RETRY}
    />,
  )
  const table = screen.getByRole("table", { name: "Top devices" })
  assert.deepEqual(
    rows(table).map((row) => row[0]),
    ["a-very-long-name.cdn.provider.example.net", "laptop 192.0.2.10"],
  )
})

test("the top blocked names are a table that its panel names", () => {
  render(
    <BlockedTable
      panel={{ data: TOP.map(({ key, blocked }) => ({ key, blocked })), problem: null }}
      notes={[]}
      retry={RETRY}
    />,
  )
  const table = screen.getByRole("table", { name: "Top blocked names" })
  assert.deepEqual(rows(table), [
    ["a-very-long-name.cdn.provider.example.net", "0"],
    ["192.0.2.10", "400"],
  ])
})

// The notes under a list say which hours it does not name. Each note is a gray line of its own
// under the rows. A list with no row has one note at most, and shows it in place of the line of
// an empty list.
const SINCE = { key: "overview.top.reachSince", values: { time: "06:00" } }
const MISSING = { key: "overview.top.reachMissing", values: { time: "06:00" } }
const NONE = { key: "overview.top.reachNone", values: {} }
const text = (key: string) => String(english(key)).replace("{{time}}", "06:00")
const linesOf = (title: string) =>
  [...(screen.getByRole("heading", { name: title }).closest("section")?.querySelectorAll("p") ?? [])].map((line) => [
    line.textContent,
    line.classList.contains("text-muted-foreground"),
  ])

test("each note of a top list is a gray line of its own under its rows", () => {
  render(
    <TopTable
      title="Top names"
      list="names"
      panel={{ data: TOP, problem: null }}
      notes={[SINCE, MISSING]}
      range="24h"
      retry={RETRY}
    />,
  )
  const table = screen.getByRole("table", { name: "Top names" })
  const first = screen.getByText(text(SINCE.key))
  assert.equal(Boolean(table.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING), true)
  assert.deepEqual(linesOf("Top names"), [
    [text(SINCE.key), true],
    [text(MISSING.key), true],
  ])
})

test("a top list with no row shows its note in place of the line of an empty list", () => {
  const view = render(
    <TopTable
      title="Top names"
      list="names"
      panel={{ data: [], problem: null }}
      notes={[NONE]}
      range="24h"
      retry={RETRY}
    />,
  )
  assert.deepEqual(
    linesOf("Top names").map(([line]) => line),
    [text(NONE.key)],
  )
  view.unmount()
  render(
    <TopTable
      title="Top names"
      list="names"
      panel={{ data: [], problem: null }}
      notes={[]}
      range="24h"
      retry={RETRY}
    />,
  )
  assert.deepEqual(
    linesOf("Top names").map(([line]) => line),
    [text("overview.noQueries")],
  )
})

test("the top blocked names with no row say that the range blocked nothing", () => {
  render(<BlockedTable panel={{ data: [], problem: null }} notes={[]} retry={RETRY} />)
  assert.deepEqual(
    linesOf(text("overview.top.blocked")).map(([line]) => line),
    [text("overview.top.noBlocked")],
  )
})

// The note of a sample says that the rows are an estimate, so it shows under rows only. An empty
// list never takes it in place of its line. The note of counts alone is a note of loss, so it comes
// as a note, and shows in place of an empty list, or under the rows that a transfer leaves.
const ONE = { key: "overview.sample.one", values: { n: 10 } }
const MIXED = { key: "overview.sample.mixed", values: {} }
const ALONE = { key: "overview.sample.alone", values: {} }

test("the note of a sample shows under the rows, after the notes of the hours", () => {
  render(
    <TopTable
      title="Top names"
      list="names"
      panel={{ data: TOP, problem: null }}
      notes={[SINCE]}
      sample={ONE}
      range="24h"
      retry={RETRY}
    />,
  )
  assert.deepEqual(linesOf("Top names"), [
    [text(SINCE.key), true],
    [String(english(ONE.key)).replaceAll("{{n, number}}", "10"), true],
  ])
})

test("an empty list never shows the note of a sample in place of its line", () => {
  for (const sample of [ONE, MIXED]) {
    const view = render(
      <TopTable
        title="Top names"
        list="names"
        panel={{ data: [], problem: null }}
        notes={[]}
        sample={sample}
        range="24h"
        retry={RETRY}
      />,
    )
    assert.deepEqual(
      linesOf("Top names").map(([line]) => line),
      [text("overview.noQueries")],
    )
    view.unmount()
  }
  render(<BlockedTable panel={{ data: [], problem: null }} notes={[]} sample={ONE} retry={RETRY} />)
  assert.deepEqual(
    linesOf(text("overview.top.blocked")).map(([line]) => line),
    [text("overview.top.noBlocked")],
  )
})

test("the note of counts alone takes the place of an empty list, and shows under the rows that stay", () => {
  const view = render(<BlockedTable panel={{ data: [], problem: null }} notes={[ALONE]} sample={null} retry={RETRY} />)
  assert.deepEqual(
    linesOf(text("overview.top.blocked")).map(([line]) => line),
    [text(ALONE.key)],
  )
  view.unmount()
  render(
    <TopTable
      title="Top names"
      list="names"
      panel={{ data: TOP, problem: null }}
      notes={[ALONE]}
      range="24h"
      retry={RETRY}
    />,
  )
  assert.deepEqual(linesOf("Top names"), [[text(ALONE.key), true]])
})
