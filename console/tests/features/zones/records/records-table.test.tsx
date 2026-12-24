// The records of a zone, RecordsTable of features/zones/records-table.tsx, rendered on the shared
// table. happy-dom lays nothing out, so the tests of the phone read the classes of the breakpoint
// `md` that do the layout in a browser. Each assert compares a text, a number or a boolean.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test } from "vitest"

import type { PageSize } from "@/features/zones/records/record-pages"
import { type RecordsEditing, RecordsTable } from "@/features/zones/records/records-table"
import type { RecordEdit } from "@/features/zones/records/records-draft"
import type { RecordLine } from "@/lib/api/zones"
import { formatHourOfDate } from "@/lib/format"

import { english } from "../../../helpers.ts"

const words = (key: string, values?: Record<string, string>) =>
  Object.entries(values ?? {}).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

const READ_AT = Date.UTC(2026, 10, 20, 12) / 1000
const WWW = "www.home.arpa. 300 IN A 192.168.1.10"
const OLD = "old.home.arpa. 300 IN A 192.168.1.99"
const GONE = "gone.home.arpa. 300 IN A 192.168.1.98"
const DMARC = '_dmarc.mail.example-department.home.arpa. 300 IN TXT "v=DMARC1; p=reject"'

const RECORDS: RecordLine[] = [
  { record: WWW, off: false },
  { record: DMARC, off: false },
  { record: OLD, off: true },
  { record: GONE, off: false },
]

const EDITS = new Map<string, RecordEdit>([
  [WWW, { kind: "edit", old: WWW, line: "www.home.arpa. 300 IN A 192.168.1.11" }],
  [GONE, { kind: "remove", line: GONE }],
])

// The draft of the page. The page makes new callbacks at each render, as `round` does here.
function editing(round = 0): RecordsEditing {
  return {
    menu: () => ["edit", "turnOff", "comment", "remove"],
    edits: EDITS,
    setTtls: new Map(),
    replaced: new Set(),
    changed: new Set([WWW, GONE]),
    recordExpiry: false,
    onAction: () => round,
    onUndo: () => round,
    onUndoReplace: () => round,
  }
}

function Records({ records = RECORDS, draft }: { records?: readonly RecordLine[]; draft?: RecordsEditing }) {
  return (
    <RecordsTable
      records={records}
      apex="home.arpa."
      more={false}
      size={25}
      onSize={() => undefined}
      readAt={READ_AT}
      editing={draft}
    />
  )
}

const has = (element: Element | null | undefined, name: string) => element?.classList.contains(name) ?? false
const table = () => screen.getByRole("table", { name: words("zones.records") })
const bodyRows = () =>
  within(table())
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByRole("columnheader").length === 0)
const rowOf = (text: string) => {
  const row = bodyRows().find((each) => each.textContent?.includes(text))
  assert.ok(row, text)
  return row
}
const cellsOf = (text: string) => within(rowOf(text)).getAllByRole("cell")

test("each record is a row with its name, its type, its TTL its data and its last change, and no actions without a draft", () => {
  render(<Records />)
  const heads = within(table()).getAllByRole("columnheader")
  assert.deepEqual(
    heads.map((head) => head.textContent),
    [words("zones.owner"), words("zones.type"), words("zones.ttl"), words("zones.data"), words("zones.changed")],
  )
  assert.equal(bodyRows().length, 4)
  const [owner, type, ttl, data] = cellsOf("192.168.1.10")
  assert.equal(owner?.textContent, "www")
  assert.equal(type?.textContent, `${words("zones.type")} A`)
  assert.equal(ttl?.textContent, `${words("zones.ttl")} 300(5m)`)
  assert.equal(data?.textContent, `${words("zones.data")} 192.168.1.10`)
  assert.equal(within(table()).queryAllByRole("button", { name: /More actions/ }).length, 0)
  // Names, types, TTLs and data use the mono face, and a TTL is at the right on a wide screen.
  assert.equal(has(rowOf("192.168.1.10"), "font-mono"), true)
  assert.equal(has(ttl, "text-right"), true)
})

// The server sends seconds. A record with no time gets an empty cell, and never a date.
test("Changed shows the time of the last change with UTC in its tip, and nothing where it is not known", async () => {
  const user = userEvent.setup()
  const at = Date.UTC(2026, 10, 19, 8, 30, 5) / 1000
  const [first, ...rest] = RECORDS
  assert.ok(first)
  render(<Records records={[{ ...first, modified_at: at }, ...rest]} />)
  const known = cellsOf("192.168.1.10")[4]
  assert.equal(known?.textContent, formatHourOfDate(Date.UTC(2026, 10, 19, 8, 30, 5)))
  assert.equal(cellsOf("192.168.1.99")[4]?.textContent, "")
  await user.click(within(rowOf("192.168.1.10")).getByRole("button", { name: known?.textContent ?? "" }))
  assert.equal(screen.queryAllByText("2026-11-19T08:30:05Z").length, 1)
})

test("Changed leaves the table below a wide screen, in the header and in each row", () => {
  render(<Records />)
  assert.equal(has(within(table()).getAllByRole("columnheader")[4], "max-2xl:hidden"), true)
  assert.deepEqual(
    bodyRows().map((row) => has(within(row).getAllByRole("cell")[4], "max-2xl:hidden")),
    [true, true, true, true],
  )
})

test("an off record is muted with its word, and a removed record is struck", () => {
  render(<Records draft={editing()} />)
  const off = rowOf("192.168.1.99")
  assert.equal(has(off.parentElement, "text-muted-foreground"), true)
  assert.equal(within(off).getByText(words("zones.off")).textContent, words("zones.off"))
  const gone = rowOf("192.168.1.98")
  assert.equal(has(gone.parentElement, "text-muted-foreground"), true)
  assert.equal(has(within(gone).getByText("gone"), "line-through"), true)
  assert.equal(has(within(gone).getByText("192.168.1.98"), "line-through"), true)
  // A record with no change is neither muted nor struck.
  const dmarc = rowOf("v=DMARC1")
  assert.equal(has(dmarc.parentElement, "text-muted-foreground"), false)
  assert.equal(dmarc.querySelectorAll(".line-through").length, 0)
})

test("an edit shows the old data struck and the new data under it, with the change of the row", () => {
  render(<Records draft={editing()} />)
  const [, , , data, , actions] = cellsOf("192.168.1.10")
  assert.equal(has(within(data as HTMLElement).getByText("192.168.1.10"), "line-through"), true)
  assert.equal(
    within(data as HTMLElement)
      .getByText("A 192.168.1.11")
      .classList.contains("line-through"),
    false,
  )
  assert.equal(actions?.textContent?.includes(words("zones.edit.changed")), true)
  const menu = within(actions as HTMLElement).getByRole("button", {
    name: words("zones.edit.actions", { record: "www A" }),
  })
  assert.equal(menu.textContent, "")
})

// The page makes new callbacks at each render. The cells read them through a context, so the
// cells stay mounted, and an open menu stays open.
test("an open menu of a record stays open when the page draws again with new callbacks", async () => {
  const user = userEvent.setup()
  const view = render(<Records draft={editing(0)} />)
  await user.click(screen.getByRole("button", { name: words("zones.edit.actions", { record: "www A" }) }))
  assert.equal(screen.queryAllByRole("menu").length, 1)
  view.rerender(<Records draft={editing(1)} />)
  view.rerender(<Records draft={editing(2)} />)
  assert.equal(screen.queryAllByRole("menu").length, 1, "the menu closed")
})

// On a phone the header goes, and each record stacks in two lines: the name, the type and the
// actions, then the TTL and the data. A long name breaks inside its line, and long data breaks
// beside the TTL, so no value takes a line of its own.
test("on a phone, each record stacks in two lines with the labels of its values", () => {
  render(<Records draft={editing()} />)
  assert.equal(has(within(table()).getAllByRole("rowgroup")[0], "max-md:hidden"), true)
  const row = rowOf("v=DMARC1")
  for (const name of ["max-md:flex", "max-md:flex-wrap", "max-md:after:basis-full", "max-md:py-2"]) {
    assert.equal(has(row, name), true, name)
  }
  const [owner, type, ttl, data, changed, actions] = within(row).getAllByRole("cell")
  const order = (cell: Element | undefined) =>
    [...(cell?.classList ?? [])].find((name) => name.startsWith("max-md:order-"))
  assert.deepEqual([owner, type, actions, ttl, data].map(order), [
    "max-md:order-1",
    "max-md:order-1",
    "max-md:order-1",
    "max-md:order-3",
    "max-md:order-3",
  ])
  for (const name of ["max-md:min-w-0", "max-md:grow", "max-md:basis-0", "max-md:max-w-fit"]) {
    assert.equal(has(owner, name), true, `the name has no ${name}`)
  }
  for (const name of ["max-md:min-w-0", "max-md:flex-1"]) assert.equal(has(data, name), true, `the data has no ${name}`)
  assert.equal(has(type, "max-md:text-muted-foreground"), true)
  assert.equal(has(actions, "max-md:ml-auto"), true)
  assert.equal(has(changed, "max-2xl:hidden"), true)
  const labels = [type, ttl, data].map((cell) => cell?.querySelector(".md\\:hidden")?.textContent?.trim())
  assert.deepEqual(labels, [words("zones.type"), words("zones.ttl"), words("zones.data")])
})

test("Next shows the next page of records", async () => {
  const user = userEvent.setup()
  const many = Array.from({ length: 27 }, (_, at) => ({
    record: `host${at + 1}.home.arpa. 300 IN A 192.0.2.${at + 1}`,
    off: false,
  }))
  render(<Records records={many} />)
  assert.equal(bodyRows().length, 25)
  await user.click(screen.getByRole("button", { name: words("pages.next") }))
  assert.deepEqual(
    bodyRows().map((row) => within(row).getAllByRole("cell")[0]?.textContent),
    ["host26", "host27"],
  )
})

// The records of a zone with the size in a state, as the page of the zone keeps it.
function Sized({ records, more = false }: { records: readonly RecordLine[]; more?: boolean }) {
  const [size, setSize] = useState<PageSize>(25)
  return <RecordsTable records={records} apex="home.arpa." more={more} size={size} onSize={setSize} readAt={READ_AT} />
}

const hosts = (count: number): RecordLine[] =>
  Array.from({ length: count }, (_, at) => ({
    record: `host${at + 1}.home.arpa. 300 IN A 192.0.2.${at + 1}`,
    off: false,
  }))

test("the pager says the place of its page, and turns off the move past each end", async () => {
  const user = userEvent.setup()
  render(<Sized records={hosts(110)} />)
  const nav = screen.getByRole("navigation", { name: words("zones.pages.label") })
  const button = (key: string) => within(nav).getByRole("button", { name: words(key) })
  const off = () => [button("pages.previous"), button("pages.next")].map((each) => each.getAttribute("aria-disabled"))
  const place = () => nav.querySelector("[aria-live]")?.textContent
  assert.equal(place(), "1–25 of 110")
  assert.deepEqual(off(), ["true", "false"])
  assert.equal(within(nav).queryByRole("button", { name: words("pages.first") }) === null, true)
  for (let move = 0; move < 4; move += 1) await user.click(button("pages.next"))
  assert.equal(place(), "101–110 of 110")
  assert.deepEqual(off(), ["false", "true"])
  await user.click(button("pages.previous"))
  await user.click(button("pages.previous"))
  assert.equal(place(), "51–75 of 110")
  // A new size keeps the first record of the page on the screen: host51 opens page 2 of 50.
  await user.click(within(nav).getByRole("combobox", { name: words("zones.pages.size") }))
  await user.click(await screen.findByRole("option", { name: "50" }))
  assert.equal(place(), "51–100 of 110")
  assert.equal(bodyRows()[0]?.querySelector("td")?.textContent, "host51")
})

test("while the server holds more records, the place says how many loaded", () => {
  render(<Sized records={hosts(4)} more />)
  const nav = screen.getByRole("navigation", { name: words("zones.pages.label") })
  assert.equal(nav.querySelector("[aria-live]")?.textContent, "1–4 of 4 loaded")
})

// Opens a tip by its button and gives the words of its popup.
async function tipOf(button: HTMLElement): Promise<string> {
  await userEvent.setup().click(button)
  const popup = await screen.findByRole("dialog", { name: button.textContent ?? "" })
  return String(document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent)
}

// The head TTL on a wide screen, and the label TTL of each row on a phone, where the head is gone,
// carry the description of TTL. That description shows only in a popup of a tip.
test("the head TTL and the label TTL of a phone row open the description of TTL, and only they show it", async () => {
  render(<Records />)
  const info = words("zones.ttlInfo")
  assert.equal(document.body.textContent?.includes(info), false, "the description of TTL shows as text")
  const head = within(table()).getAllByRole("columnheader")[2] as HTMLElement
  assert.equal(await tipOf(within(head).getByRole("button", { name: words("zones.ttl") })), info)
  await userEvent.setup().keyboard("{Escape}")
  const ttl = cellsOf("192.168.1.10")[2] as HTMLElement
  assert.equal(await tipOf(within(ttl).getByRole("button", { name: words("zones.ttl") })), info)
})

test("the type of each record opens its description, and a type with none is text", async () => {
  render(
    <Records
      records={[
        { record: WWW, off: false },
        { record: "odd.home.arpa. 300 IN TYPE65000 \\# 0", off: false },
      ]}
    />,
  )
  const type = cellsOf("192.168.1.10")[1] as HTMLElement
  assert.equal(await tipOf(within(type).getByRole("button", { name: "A" })), words("queries.path.typeInfo.A"))
  const odd = cellsOf("TYPE65000")[1] as HTMLElement
  assert.equal(within(odd).queryAllByRole("button").length, 0)
  assert.equal(odd.textContent, `${words("zones.type")} TYPE65000`)
})

test("a click on a record opens its form, an off one its comment, and a removed one nothing", async () => {
  const user = userEvent.setup()
  const log: string[] = []
  const draft: RecordsEditing = {
    ...editing(),
    menu: (line) => (line.off ? ["turnOn", "comment", "remove"] : ["edit", "turnOff", "comment", "remove"]),
    onAction: (line, item) => log.push(`${item} ${line.record.split(".")[0] ?? ""}`),
  }
  render(<Records draft={draft} />)
  for (const name of ["www", "old", "gone"]) {
    const cell = cellsOf(name).at(-2)
    assert.ok(cell)
    await user.click(cell)
  }
  assert.deepEqual(log, ["edit www", "comment old"])
})
