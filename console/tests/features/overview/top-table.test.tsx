// The top lists of features/overview/top-table.tsx on DataTable, rendered (task 12 of
// docs/07-parity/07-audit-fixes.md). Each list is a table that the title of its panel names. The
// key of a row is cut at the end of its cell, so the text of the key gives its full text in its
// title: the name, or a device with its address.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { BlockedTable, TopTable } from "@/features/overview/top-table"
import type { TopRow } from "@/lib/top-rows"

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
