// The ANAME records of a zone, AnameTable of features/zones/aname-table.tsx, rendered on the shared
// table. happy-dom lays nothing out, so the tests of the phone read the classes of the breakpoint
// `md` that do the layout in a browser. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import { test } from "vitest"

import { AnameTable } from "@/features/zones/stub/aname-table"
import type { AnameLine } from "@/features/zones/stub/stub"

import { english } from "../../../helpers.ts"

const words = (key: string) => String(english(key))
const word = (key: string) => ({ key, values: {} })

const LINES: AnameLine[] = [
  {
    owner: "@",
    state: { word: word("zones.aname.stateOf.fresh"), color: "pine" },
    checked: "2026-11-20 12:04",
    succeeded: "2026-11-20 12:04",
  },
  {
    owner: "cdn",
    state: { word: word("zones.aname.stateOf.missing"), color: "crimson" },
    checked: "2026-11-20 12:00",
    succeeded: null,
  },
  {
    owner: "www",
    state: { word: { key: "zones.aname.stateOf.other", values: { state: "checking" } }, color: null },
    checked: null,
    succeeded: null,
  },
]

const has = (element: Element | null | undefined, name: string) => element?.classList.contains(name) ?? false
const table = () => screen.getByRole("table", { name: words("zones.aname.title") })
const bodyRows = () =>
  within(table())
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByRole("columnheader").length === 0)
// The text of a cell without its label of a phone.
const valueOf = (cell: Element | undefined) =>
  [...(cell?.childNodes ?? [])]
    .filter((node) => !(node instanceof Element && node.classList.contains("md:hidden")))
    .map((node) => node.textContent)
    .join("")

test("each ANAME record is a row with its name, its state in its color, and its two times", () => {
  render(<AnameTable lines={LINES} />)
  assert.equal(screen.getByRole("heading", { level: 2 }).textContent, words("zones.aname.title"))
  assert.deepEqual(
    within(table())
      .getAllByRole("columnheader")
      .map((head) => head.textContent),
    [
      words("zones.aname.owner"),
      words("zones.aname.state"),
      words("zones.aname.checked"),
      words("zones.aname.succeeded"),
    ],
  )
  const cells = bodyRows().map((row) => within(row).getAllByRole("cell"))
  assert.deepEqual(
    cells.map((row) => [row[0]?.textContent, row[1]?.textContent, valueOf(row[2]), valueOf(row[3])]),
    [
      ["@", "Fresh", "2026-11-20 12:04", "2026-11-20 12:04"],
      ["cdn", "Missing", "2026-11-20 12:00", "–"],
      ["www", "checking", "–", "–"],
    ],
  )
  const states = cells.map((row) => row[1]?.firstElementChild)
  assert.deepEqual(
    states.map((state) => state?.getAttribute("class")),
    ["text-pine", "text-crimson", "text-muted-foreground"],
  )
  // The name and the times use the mono face.
  for (const at of [0, 2, 3]) assert.equal(has(cells[0]?.[at], "font-mono"), true)
})

// On a phone the header goes, and each row is a grid of two lines: the name and the state, then
// the two times with their labels, which a screen reader hears.
test("on a phone, each row is a grid of two lines, and each time has its label", () => {
  render(<AnameTable lines={LINES} />)
  assert.equal(has(within(table()).getAllByRole("rowgroup")[0], "max-md:hidden"), true)
  const row = bodyRows()[1] as HTMLElement
  for (const name of ["max-md:grid", "max-md:grid-cols-2", "max-md:py-2"]) assert.equal(has(row, name), true, name)
  const [owner, state, checked, succeeded] = within(row).getAllByRole("cell")
  assert.equal(has(owner, "max-md:min-w-0"), true)
  assert.equal(has(state, "max-md:text-right"), true)
  for (const [cell, key] of [
    [checked, "zones.aname.checked"],
    [succeeded, "zones.aname.succeeded"],
  ] as const) {
    assert.deepEqual([has(cell, "max-md:flex-col"), has(cell, "max-md:text-xs")], [true, true])
    const label = cell?.querySelector(".md\\:hidden")
    assert.equal(label?.textContent?.trim(), words(key))
    assert.equal(label?.getAttribute("aria-hidden"), null, "the label is hidden from a screen reader")
  }
})
