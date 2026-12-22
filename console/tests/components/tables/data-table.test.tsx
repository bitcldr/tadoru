// DataTable of components/tables/data-table.tsx, rendered. It draws the header row, the rows and
// the layout of a phone of each table whose columns a feature keeps. happy-dom lays nothing out,
// so the tests of the phone read the classes of the breakpoint `md` that do the layout in a
// browser.
import assert from "node:assert/strict"

import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { type ComponentProps, useMemo } from "react"
import { test } from "vitest"

import { DataTable } from "@/components/tables/data-table"
import { OpenRow } from "@/components/tables/open-row"

type Fruit = { id: string; name: string; count: number }

const FRUITS: readonly Fruit[] = [
  { id: "f1", name: "apple", count: 3 },
  { id: "f2", name: "pear", count: 12 },
  { id: "f3", name: "plum", count: 0 },
]

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, Fruit>()

type Props = Omit<
  ComponentProps<typeof DataTable<typeof features, Fruit>>,
  "table" | "label" | "phone" | "columns" | "rows"
> & {
  phone?: "stack" | "keep"
  // The ids of the rows to draw, as a virtual table draws the rows near the view.
  only?: readonly string[]
}

// A table of fruits as a feature writes one: its columns, its rows, and DataTable. The cell of
// "Note" holds an input, so a test can see whether a cell stays mounted.
function Fruits({ phone = "stack", only, ...rest }: Props) {
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("name", { header: "Name", cell: (info) => info.getValue() }),
        helper.accessor("count", { header: "Count", cell: (info) => info.getValue() }),
        helper.display({
          id: "note",
          header: "Note",
          cell: ({ row }) => <input aria-label={`Note of ${row.original.name}`} />,
        }),
      ]),
    [],
  )
  const table = useTable({ features, columns, data: [...FRUITS], getRowId: (row) => row.id })
  const rows = only === undefined ? undefined : table.getRowModel().rows.filter((row) => only.includes(row.id))
  return (
    <DataTable
      table={table}
      label="Fruits"
      phone={phone}
      columns={{ count: { head: "text-right", cell: "text-right tabular-nums" } }}
      rows={rows}
      {...rest}
    />
  )
}

const texts = (elements: readonly Element[]) => elements.map((element) => element.textContent)
const has = (element: Element | null, name: string) => element?.classList.contains(name) ?? false

// The rows of the body, without the header row.
const bodyRows = () =>
  screen.getAllByRole("row").filter((row) => within(row).queryAllByRole("columnheader").length === 0)

test("the header row names each column for a screen reader", () => {
  render(<Fruits />)
  const table = screen.getByRole("table", { name: "Fruits" })
  const heads = within(table).getAllByRole("columnheader")
  assert.deepEqual(texts(heads), ["Name", "Count", "Note"])
  assert.deepEqual(
    heads.map((head) => head.getAttribute("scope")),
    ["col", "col", "col"],
  )
  // The class of a column goes on its header, and only there.
  assert.deepEqual(
    heads.map((head) => has(head, "text-right")),
    [false, true, false],
  )
})

test("each row holds its cells in the order of the columns, with the class of each column", () => {
  render(<Fruits />)
  const rows = bodyRows()
  assert.deepEqual(
    rows.map((row) => texts(within(row).getAllByRole("cell")).slice(0, 2)),
    [
      ["apple", "3"],
      ["pear", "12"],
      ["plum", "0"],
    ],
  )
  const counts = rows.map((row) => within(row).getAllByRole("cell")[1] ?? null)
  assert.deepEqual(
    counts.map((cell) => has(cell, "tabular-nums")),
    [true, true, true],
  )
  // Without groups, the rows share one body.
  assert.equal(screen.getAllByRole("rowgroup").length, 2)
})

test("on a phone, a stacked table hides its header row and stacks the cells of each row", () => {
  render(<Fruits phone="stack" />)
  const table = screen.getByRole("table", { name: "Fruits" })
  assert.equal(has(within(table).getAllByRole("rowgroup")[0] ?? null, "max-md:hidden"), true)
  assert.equal(has(table, "max-md:block"), true)
  const row = bodyRows()[0] ?? null
  assert.equal(has(row, "max-md:flex"), true)
  const cell = row === null ? null : (within(row).getAllByRole("cell")[0] ?? null)
  assert.deepEqual([has(cell, "max-md:block"), has(cell, "max-md:p-0")], [true, true])
})

test("on a phone, a table that keeps its layout keeps its header row and its columns", () => {
  render(<Fruits phone="keep" />)
  const table = screen.getByRole("table", { name: "Fruits" })
  assert.equal(within(table).queryAllByRole("columnheader").length, 3)
  assert.equal(bodyRows().length, 3)
  assert.equal(has(within(table).getAllByRole("rowgroup")[0] ?? null, "max-md:hidden"), false)
  assert.equal(has(table, "max-md:block"), false)
  const row = bodyRows()[0] ?? null
  assert.equal(has(row, "max-md:flex"), false)
  const cell = row === null ? null : (within(row).getAllByRole("cell")[0] ?? null)
  assert.equal(has(cell, "max-md:block"), false)
})

test("a row of a group shows its lines under it, in one cell as wide as the row", () => {
  render(
    <Fruits
      group={(row) => ({
        id: `fruit-${row.id}`,
        "aria-current": row.id === "f2" ? "true" : undefined,
        under: row.original.count === 0 ? <p>None left.</p> : null,
      })}
    />,
  )
  // The group of the header row comes first.
  const groups = screen.getAllByRole("rowgroup").slice(1)
  assert.deepEqual(
    groups.map((group) => group.id),
    ["fruit-f1", "fruit-f2", "fruit-f3"],
  )
  assert.deepEqual(
    groups.map((group) => group.getAttribute("aria-current")),
    [null, "true", null],
  )
  const plum = groups[2]
  assert.ok(plum)
  const lines = within(plum).getAllByRole("row")
  assert.equal(lines.length, 2)
  const under = within(lines[1] as HTMLElement).getByRole("cell")
  assert.equal(under.textContent, "None left.")
  assert.equal(under.getAttribute("colspan"), "3")
  // The cells of a row with lines under it have no padding at the bottom; the others keep theirs.
  const first = (group: HTMLElement) => within(group).getAllByRole("cell")[0] ?? null
  assert.deepEqual([has(first(plum), "pt-2.5"), has(first(plum), "py-2.5")], [true, false])
  assert.equal(has(first(groups[0] as HTMLElement), "py-2.5"), true)
  assert.equal(within(groups[0] as HTMLElement).getAllByRole("row").length, 1)
})

test("a row of a group draws its own rows after it, and a class for a cell of a column", () => {
  render(
    <Fruits
      phone="keep"
      group={(row) => ({
        after:
          row.id === "f1" ? (
            <tr>
              <td colSpan={3}>Picked by the kitchen</td>
            </tr>
          ) : null,
        cellClass: row.id === "f1" ? (id) => (id === "count" ? "max-md:pb-1" : undefined) : undefined,
      })}
    />,
  )
  // The group of the header row comes first.
  const groups = screen.getAllByRole("rowgroup").slice(1)
  const apple = groups[0] as HTMLElement
  const lines = within(apple).getAllByRole("row")
  assert.deepEqual(texts(lines.slice(1)), ["Picked by the kitchen"])
  assert.equal(within(groups[1] as HTMLElement).getAllByRole("row").length, 1)
  const cells = within(lines[0] as HTMLElement).getAllByRole("cell")
  assert.deepEqual(
    cells.map((cell) => has(cell, "max-md:pb-1")),
    [false, true, false],
  )
  // Rows after the row are no lines under it, so the cells keep their padding at the bottom.
  assert.equal(has(cells[0] ?? null, "py-2.5"), true)
  const pear = within(groups[1] as HTMLElement).getAllByRole("cell")
  assert.equal(has(pear[1] ?? null, "max-md:pb-1"), false)
})

test("each size gives the header and the cells their padding", () => {
  const view = render(<Fruits phone="keep" />)
  const look = () => {
    const head = screen.getAllByRole("columnheader")[0] ?? null
    const cell = within(bodyRows()[0] as HTMLElement).getAllByRole("cell")[0] ?? null
    return {
      headRow: has(screen.getAllByRole("row")[0] ?? null, "h-10"),
      head: [has(head, "px-3"), has(head, "py-1.5"), has(head, "whitespace-nowrap")],
      cell: [has(cell, "px-3"), has(cell, "py-2.5"), has(cell, "py-1.5")],
    }
  }
  assert.deepEqual(look(), { headRow: true, head: [true, false, true], cell: [true, true, false] })
  view.rerender(<Fruits phone="keep" size="list" />)
  assert.deepEqual(look(), { headRow: false, head: [false, true, false], cell: [false, false, true] })
  view.rerender(<Fruits phone="keep" size="line" />)
  assert.deepEqual(look(), { headRow: true, head: [true, false, false], cell: [true, false, false] })
})

// A row of text that can wrap: 36 px high with one line, each cell at the top of the row, and a
// stacked row of a phone with the same padding.
test("the size of a row that wraps sets its cells at the top, with the padding of its phone row", () => {
  const view = render(<Fruits size="wrap" />)
  const row = () => bodyRows()[0] ?? null
  const cell = () => within(row() as HTMLElement).getAllByRole("cell")[0] ?? null
  assert.deepEqual(
    [has(cell(), "px-3"), has(cell(), "py-2"), has(cell(), "py-2.5"), has(row(), "align-top")],
    [true, true, false, true],
  )
  assert.deepEqual([has(row(), "max-md:py-2"), has(row(), "max-md:py-2.5")], [true, false])
  assert.equal(has(screen.getAllByRole("row")[0] ?? null, "h-10"), true)
  // Lines under a row take the place of the padding at the bottom, on a phone too.
  view.rerender(<Fruits size="wrap" group={() => ({ under: <p>Under.</p> })} />)
  assert.deepEqual([has(cell(), "pt-2"), has(cell(), "py-2")], [true, false])
  assert.deepEqual([has(row(), "max-md:pt-2"), has(row(), "max-md:py-2")], [true, false])
  // The other sizes keep the padding of their phone row, and no row of theirs is at the top.
  view.rerender(<Fruits />)
  assert.deepEqual([has(row(), "max-md:py-2.5"), has(row(), "align-top")], [true, false])
  view.rerender(<Fruits group={() => ({ under: <p>U</p> })} />)
  assert.deepEqual([has(row(), "max-md:pt-2.5"), has(row(), "max-md:py-2.5")], [true, false])
})

// A cell that names its row is a header of the row, so a screen reader reads it with each other
// cell of the row. A class of the header row goes on that row alone.
test("the cell of a row header column names its row, and the header row takes its own class", () => {
  render(<Fruits phone="keep" rowHeader="name" headRowClass="max-md:grid" rowClass="max-md:flex" />)
  const names = screen.getAllByRole("rowheader")
  assert.deepEqual(texts(names), ["apple", "pear", "plum"])
  assert.deepEqual(
    names.map((name) => [name.tagName, name.getAttribute("scope"), has(name, "text-left"), has(name, "font-normal")]),
    Array.from({ length: 3 }, () => ["TH", "row", true, true]),
  )
  // The other cells of a row stay cells, after the header of the row.
  assert.deepEqual(
    bodyRows().map((row) => within(row).getAllByRole("cell").length),
    [2, 2, 2],
  )
  const [head, ...rows] = screen.getAllByRole("row")
  assert.deepEqual([has(head ?? null, "max-md:grid"), has(head ?? null, "max-md:flex")], [true, false])
  assert.deepEqual(
    rows.map((row) => has(row, "max-md:grid")),
    [false, false, false],
  )
})

test("a cell stays mounted when the table draws again with new functions", async () => {
  const user = userEvent.setup()
  const view = render(<Fruits group={() => ({ under: null })} rowClass="a" />)
  await user.type(screen.getByRole("textbox", { name: "Note of pear" }), "ripe")
  view.rerender(<Fruits group={() => ({ under: <p>Fresh.</p> })} rowClass="b" />)
  assert.equal((screen.getByRole("textbox", { name: "Note of pear" }) as HTMLInputElement).value, "ripe")
  view.rerender(<Fruits group={() => ({ under: null })} rowClass="c" />)
  assert.equal((screen.getByRole("textbox", { name: "Note of pear" }) as HTMLInputElement).value, "ripe")
})

test("a heading takes the place of the header of its column, and a column that sorts says its order", () => {
  render(
    <Fruits
      heading={(header) => (header.column.id === "count" ? <button type="button">Sort by count</button> : "Other")}
      sortOf={(id) => (id === "count" ? "descending" : undefined)}
    />,
  )
  const heads = screen.getAllByRole("columnheader")
  assert.deepEqual(texts(heads), ["Other", "Sort by count", "Other"])
  assert.deepEqual(
    heads.map((head) => head.getAttribute("aria-sort")),
    [null, "descending", null],
  )
})

test("a table without its header row, with its own rows around a part of the rows", async () => {
  const user = userEvent.setup()
  const clicked: string[] = []
  function Part() {
    return (
      <Fruits
        withHead={false}
        only={["f2", "f3"]}
        top={
          <tr>
            <td colSpan={3}>Above</td>
          </tr>
        }
        bottom={
          <tr>
            <td colSpan={3}>Below</td>
          </tr>
        }
        onRowClick={(row) => clicked.push(row.original.name)}
      />
    )
  }
  render(<Part />)
  assert.equal(screen.queryAllByRole("columnheader").length, 0)
  assert.deepEqual(
    bodyRows().map((row) => within(row).getAllByRole("cell")[0]?.textContent),
    ["Above", "pear", "plum", "Below"],
  )
  await user.click(screen.getByText("pear"))
  assert.deepEqual(clicked, ["pear"])
})

// A table whose rows open: the name is an OpenRow, and a cell has another button.
function Opening({ log }: { log: string[] }) {
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("name", {
          header: "Name",
          cell: ({ row }) => (
            <OpenRow label={`Edit ${row.original.name}`} onClick={() => log.push(`open ${row.original.name}`)}>
              {row.original.name}
            </OpenRow>
          ),
        }),
        helper.accessor("count", { header: "Count", cell: (info) => info.getValue() }),
        helper.display({
          id: "menu",
          header: "",
          cell: ({ row }) => (
            <button type="button" onClick={() => log.push(`menu ${row.original.name}`)}>
              {`Menu of ${row.original.name}`}
            </button>
          ),
        }),
      ]),
    [log],
  )
  const table = useTable({ features, columns, data: [...FRUITS], getRowId: (row) => row.id })
  return <DataTable table={table} label="Fruits" phone="stack" columns={{}} opens={(row) => row.original.count > 0} />
}

test("a click on a row that opens presses its name, and the focus goes to the name", async () => {
  const user = userEvent.setup()
  const log: string[] = []
  render(<Opening log={log} />)
  await user.click(screen.getByRole("cell", { name: "12" }))
  assert.deepEqual(log, ["open pear"])
  assert.equal(document.activeElement?.getAttribute("aria-label"), "Edit pear")
  await user.click(screen.getByRole("button", { name: "Edit pear" }))
  assert.deepEqual(log, ["open pear", "open pear"], "a click on the name opens once")
})

test("a click on another button of the row, or on a row that does not open, opens nothing", async () => {
  const user = userEvent.setup()
  const log: string[] = []
  render(<Opening log={log} />)
  await user.click(screen.getByRole("button", { name: "Menu of apple" }))
  await user.click(screen.getByRole("cell", { name: "0" }))
  assert.deepEqual(log, ["menu apple"])
})
