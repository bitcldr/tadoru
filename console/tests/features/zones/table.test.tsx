// The zones table of features/zones/table.tsx on DataTable, rendered. The page makes a new
// onRemove at each render, and an open menu of a row stays open when the table draws again,
// as the menus of the devices tables do.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { ZoneTable } from "@/features/zones/table"
import type { ZoneListRow } from "@/features/zones/view"
import { sessionOf } from "../../helpers.ts"

vi.mock("@/components/nav/link", () => ({
  NavLink: ({ children, className }: { children: ReactNode; className?: string }) => (
    <a href="/zones/" className={className}>
      {children}
    </a>
  ),
}))

const word = (key: string) => ({ key, values: {} })

// A viewer sees no menu, and an admin sees the menu of each row.
const VIEWER = sessionOf("viewer")
const ADMIN = sessionOf("admin")

const ROWS: ZoneListRow[] = [
  {
    id: "home",
    name: "home.arpa",
    kind: word("zones.kindWord.primary"),
    state: { word: word("zones.stateWord.dynamic"), color: "pine" },
    records: 42,
    serial: 2026112001,
    reason: null,
    forgottenFreeze: null,
    signed: false,
    rawKind: "primary",
    rawState: "dynamic",
    madeBy: undefined,
  },
  {
    id: "lab",
    name: "lab.example",
    kind: word("zones.kindWord.primary"),
    state: { word: word("zones.stateWord.atFiles"), color: "crimson" },
    records: null,
    serial: null,
    reason: "The journal of the zone could not be written.",
    forgottenFreeze: null,
    signed: false,
    rawKind: "primary",
    rawState: "static",
    madeBy: undefined,
  },
]

const SORT = { sort: "name", order: "asc", onSort: () => undefined } as const

test("each zone is a row with its cells, and the words of the server under its row", () => {
  render(<ZoneTable {...SORT} rows={ROWS} session={VIEWER} onRemove={() => undefined} />)
  const table = screen.getByRole("table", { name: "Zones" })
  const heads = within(table)
    .getAllByRole("columnheader")
    .map((head) => head.textContent)
  assert.deepEqual(heads, ["Name", "Kind", "State", "Records", "Serial"])
  // The group of the header row, then one group for each zone.
  const [, home, lab, ...more] = within(table).getAllByRole("rowgroup")
  assert.ok(home && lab)
  assert.equal(more.length, 0)
  assert.equal(within(home).getAllByRole("row").length, 1)
  const labRows = within(lab).getAllByRole("row")
  assert.equal(labRows.length, 2)
  assert.equal(labRows[1]?.textContent, "The journal of the zone could not be written.")
})

test("a zone that serves signed answers has the mark beside its state, and each other zone has none", () => {
  const [home, lab] = ROWS
  assert.ok(home && lab)
  render(<ZoneTable {...SORT} rows={[{ ...home, signed: true }, lab]} session={VIEWER} onRemove={() => undefined} />)
  const cells = (zone: string) =>
    [...(screen.getByText(zone).closest("tr")?.querySelectorAll("td") ?? [])].map((cell) => cell.textContent)
  assert.equal(cells("home.arpa")[2], "Takes updatesSigned")
  assert.equal(cells("lab.example")[2], "Journal failed")
  assert.equal(screen.queryAllByText("Signed").length, 1)
})

test("an open menu of a row stays open when the page draws the table again", async () => {
  const user = userEvent.setup()
  const removed: string[] = []
  const view = render(
    <ZoneTable {...SORT} rows={ROWS} session={ADMIN} onRemove={(row) => removed.push(`first ${row.id}`)} />,
  )
  await user.click(screen.getByRole("button", { name: "More actions for home.arpa" }))
  await screen.findByRole("menuitem", { name: "Remove zone" })
  // The page draws again, as after a read, with a new function.
  view.rerender(
    <ZoneTable {...SORT} rows={ROWS} session={ADMIN} onRemove={(row) => removed.push(`second ${row.id}`)} />,
  )
  assert.equal(screen.queryAllByRole("menuitem", { name: "Remove zone" }).length, 1, "the menu closed")
  await user.click(screen.getByRole("menuitem", { name: "Remove zone" }))
  assert.deepEqual(removed, ["second home"])
})

// The classes of the cell that holds `text` in the row of `zone`.
function cellClasses(zone: string, text: string): string[] {
  const name = screen.getByText(zone)
  const row = name.closest("tr")
  assert.ok(row)
  const cell = within(row)
    .getAllByRole("cell")
    .find((each) => each.textContent === text)
  assert.ok(cell, `no cell "${text}" in the row of ${zone}`)
  return [...cell.classList]
}

test("on a phone, the name and the menu share the first line, and the state takes a line of its own", () => {
  const rows: ZoneListRow[] = [
    {
      id: "printers",
      name: "catalog.printers-and-cameras.office.example",
      kind: word("zones.kindWord.catalog"),
      state: { word: word("zones.stateWord.catalog"), color: null },
      records: 42,
      serial: 2026112001,
      reason: null,
      forgottenFreeze: null,
      signed: false,
      rawKind: "catalog",
      rawState: "static",
      madeBy: undefined,
    },
  ]
  render(<ZoneTable {...SORT} rows={rows} session={ADMIN} onRemove={() => undefined} />)
  const zone = "catalog.printers-and-cameras.office.example"
  const menu = screen.getByRole("button", { name: `More actions for ${zone}` }).closest("td")
  assert.ok(menu)
  const menuClasses = [...menu.classList]
  // A cell of 1 px on a phone pushes its button past the right edge of the row.
  assert.equal(menuClasses.includes("w-px"), false, "the menu cell is 1 px wide on a phone")
  assert.equal(menuClasses.includes("md:w-px"), true)
  assert.equal(menuClasses.includes("max-md:order-1"), true)
  assert.equal(cellClasses(zone, zone).includes("max-md:order-1"), true)
  // A long state on the first line squeezes the name to a few characters, so it takes the
  // whole second line, and wraps there if it is longer than the row.
  const state = cellClasses(zone, "Built from its members")
  assert.equal(state.includes("max-md:order-1"), false, "the state shares the line of the name")
  assert.equal(state.includes("max-md:basis-full"), true)
  assert.equal(state.includes("whitespace-nowrap"), false, "the state cannot wrap on a phone")
  assert.equal(state.includes("md:whitespace-nowrap"), true)
})

test("only the rows of the zones that the account can remove have a menu, and no other account has its column", () => {
  const zones = (level: string) => sessionOf("limited", { zones: [{ zone: "home.arpa.", level }] })
  const lab = { ...ROWS[0]!, id: "lab", name: "lab.home.arpa" }
  const rows = [{ ...ROWS[0]!, name: "home.arpa", rawKind: "primary", rawState: "static" } as const, lab]
  const view = render(<ZoneTable {...SORT} rows={rows} session={zones("delete")} onRemove={() => undefined} />)
  const names = () =>
    screen.queryAllByRole("button", { name: /^More actions for/ }).map((each) => each.getAttribute("aria-label"))
  assert.deepEqual(names(), ["More actions for home.arpa"])
  view.rerender(<ZoneTable {...SORT} rows={rows} session={zones("modify")} onRemove={() => undefined} />)
  assert.deepEqual(names(), [])
  assert.equal(screen.queryAllByRole("columnheader", { name: "Actions" }).length, 0)
})
