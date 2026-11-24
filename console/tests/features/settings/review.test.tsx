// The review of a settings form, Review of features/settings/review.tsx, rendered. Its
// table keeps a short value whole: a value of a setting breaks
// at any letter (ValueView of features/settings/value.tsx), so in a table of automatic layout the
// column of a short value shrank to one letter beside a long refusal or a long list, and "24/56"
// showed as "24/5" and "6". happy-dom has no layout, so the tests read the classes of the table.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { cleanup, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { Setting } from "@/features/settings/field"
import { SettingsForm } from "@/features/settings/form"
import { Review } from "@/features/settings/review"
import type { Check } from "@/lib/drafts/check"
import type { Change } from "@/lib/drafts/draft"
import { FIELDS, type Field } from "@/lib/drafts/fields"
import { rulesOf, withRules } from "@/lib/drafts/rules"
import { inputOf } from "@/lib/drafts/values"

import { english, json, readFixture, serverTag } from "../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))

function ruled(file: Field["file"], key: string): Field {
  const field = FIELDS.find((other) => other.file === file && other.key === key)
  assert.ok(field !== undefined, key)
  return withRules(field, rulesOf(readFixture(), file))
}

const SERVER = FIELDS.filter((field) => field.file === "server").map((field) =>
  withRules(field, rulesOf(readFixture(), "server")),
)
const NODE = FIELDS.filter((field) => field.file === "node").map((field) =>
  withRules(field, rulesOf(readFixture(), "node")),
)
const LIST: Change = {
  key: "forwarders",
  old: ["192.0.2.1"],
  new: ["192.0.2.1", "tls://dns.example (192.0.2.2)"],
  restart: false,
}
const SHORT: Change = { key: "max_retries", old: 2, new: 5, restart: false }

// The review, open, with the changes and the answer of the dry run.
async function opened(changes: Change[], check: Check | null = null, file: Field["file"] = "server") {
  const user = userEvent.setup()
  render(
    <Review
      file={file}
      fields={file === "server" ? SERVER : NODE}
      changes={changes}
      blocked={false}
      tagged
      saving={false}
      check={check}
      onOpen={() => undefined}
      onClose={() => undefined}
      onSave={async () => undefined}
    />,
  )
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  return await screen.findByRole("table")
}

const classesOf = (element: Element | null | undefined) => element?.getAttribute("class")?.split(" ") ?? []

// A class that gives an element a width of its own, with or without a prefix such as md:.
const WIDTH = /(^|:)((min-|max-)?w-|basis-|size-)/

test("the width guard finds a width with a prefix", () => {
  for (const name of ["w-1/4", "md:w-1/4", "max-md:min-w-20", "basis-1/3", "md:size-8"]) {
    assert.match(name, WIDTH, name)
  }
  for (const name of ["px-3", "font-normal", "max-md:hidden", "break-words"]) assert.doesNotMatch(name, WIDTH, name)
})

// Each change is a row of the table: the label of the setting as the header of its row, then the
// old value and the new value, in the order of the changes. A setting that applies only after a
// restart says so under its label.
test("each change is a row named by its setting, with its old and its new value", async () => {
  const table = await opened([LIST, { ...SHORT, restart: true }])
  assert.equal(table.getAttribute("aria-label"), words("settings.reviewTitle"))
  const rows = within(table)
    .getAllByRole("row")
    .filter((row) => within(row).queryAllByRole("rowheader").length > 0)
  assert.deepEqual(
    rows.map((row) => within(row).getByRole("rowheader").textContent),
    [
      words("settingsFields.server.forwarders.label"),
      `${words("settingsFields.server.max_retries.label")}${words("settings.restartRow")}`,
    ],
  )
  assert.deepEqual(
    rows.map((row) =>
      within(row)
        .getAllByRole("cell")
        .map((cell) => cell.textContent),
    ),
    [
      ["192.0.2.1", "192.0.2.1tls://dns.example (192.0.2.2)"],
      ["2", "5"],
    ],
  )
})

// From the width of md, a fixed layout gives each of the three columns a third of the table,
// whatever the others hold. The table is as wide as the drawer, so nothing overflows.
test("on a wide drawer the review table gives each column its own third", async () => {
  const table = await opened([LIST, SHORT])
  assert.equal(classesOf(table).includes("w-full") && classesOf(table).includes("table-fixed"), true)
  assert.equal(table.querySelector("col, colgroup") === null, true, "a column of its own width can squeeze the others")
  const heads = within(table).getAllByRole("columnheader")
  assert.equal(heads.length, 3)
  assert.deepEqual(
    heads.flatMap((head) => classesOf(head).filter((name) => WIDTH.test(name))),
    [],
    "a head sets a width",
  )
})

// Below md, the drawer is as wide as the phone. The label of a setting takes its own line over the
// two values, so each value has half of the drawer, in place of a third. The head "Setting" stays
// for a screen reader alone.
test("on a phone the label takes its own line over the two values", async () => {
  const table = await opened([SHORT])
  const [head, body] = [table.querySelector("thead"), table.querySelector("tbody")]
  for (const part of [table, head, body]) assert.equal(classesOf(part).includes("max-md:block"), true)
  const rows = within(table).getAllByRole("row")
  assert.deepEqual(
    rows.map((row) => classesOf(row).includes("max-md:grid") && classesOf(row).includes("max-md:grid-cols-2")),
    [true, true],
    "the head row and the row of a change are each a grid of two columns",
  )
  const [setting] = within(table).getAllByRole("columnheader")
  assert.equal(setting?.textContent, words("settings.reviewSetting"))
  assert.equal(classesOf(setting).includes("max-md:sr-only"), true)
  const label = within(table).getByRole("rowheader")
  assert.equal(label.textContent, words("settingsFields.server.max_retries.label"))
  // The label breaks a long word only where it does not fit its column.
  for (const name of ["max-md:col-span-2", "break-words"]) assert.equal(classesOf(label).includes(name), true, name)
})

// A refusal of the server is a row of its own under its change, as wide as the table, so it does
// not take a third of the table on its own.
test("a refusal takes its own row under its change, once", async () => {
  const detail = "max_retries must be at most 4"
  const problem = { type: "urn:tadoru:problem:invalid-setting", title: "Invalid setting", status: 422, detail }
  const table = await opened([SHORT, LIST], { kind: "refused", field: "max_retries", problem, provisional: false })
  const rows = within(table).getAllByRole("row")
  const texts = rows.map((row) => row.textContent ?? "")
  const at = texts.findIndex((row) => row.includes(words("settingsFields.server.max_retries.label")))
  const refusal = rows[at + 1]
  assert.equal(refusal?.textContent?.includes(detail), true, "the row under the change is not the refusal")
  assert.equal(texts.filter((row) => row.includes(detail)).length, 1, "the refusal shows more than once")
  assert.equal(rows[at]?.textContent?.includes(detail), false, "the refusal is inside the row of the change")
  const cell = refusal?.querySelector("td")
  assert.equal(cell?.getAttribute("colspan"), "3")
  for (const name of ["text-crimson", "break-words", "max-md:block"]) {
    assert.equal(classesOf(cell).includes(name), true, `the refusal has no ${name}`)
  }
  assert.equal(classesOf(refusal).includes("max-md:block"), true)
})

// An entry of a list that wraps has a hanging indent in the review, so its next line does not
// look like the next entry. A long list or name still breaks inside its column.
test("each entry of a list in the review has a hanging indent, and a long value breaks inside its column", async () => {
  const table = await opened([LIST, { key: "zones.name_server", old: null, new: "ns1.example.", restart: false }])
  const entries = [...table.querySelectorAll("td span span")].filter((span) => span.textContent?.includes("192.0.2"))
  assert.equal(entries.length, 3, "both values of the change show their entries")
  for (const entry of entries) assert.deepEqual(classesOf(entry), ["pl-[2ch]", "-indent-[2ch]"])
  for (const entry of entries) {
    assert.deepEqual(classesOf(entry.parentElement), ["flex", "flex-col", "font-mono", "break-all"])
  }
  assert.deepEqual(classesOf(within(table).getByText("ns1.example.")), ["font-mono", "break-all"])
})

// The entries of an access list and of the rules of a transfer take the indent too.
test("each entry of an access list and of the rules of a transfer has the hanging indent in the review", async () => {
  const entries = (table: HTMLElement) => [...table.querySelectorAll("td > span > span")]
  const rules = { key: "zones.transfer.allow", old: [{ from: ["192.0.2.0/24"] }], restart: false }
  // A table goes to the review as its entries, which the type of a value of one setting does not name.
  const added = [{ from: ["192.0.2.0/24"] }, { from: ["198.51.100.0/28"] }] as unknown as Change["new"]
  const transfer = await opened([{ ...rules, new: added }])
  assert.equal(entries(transfer).length, 3, "both values of the rules show their entries")
  for (const entry of entries(transfer)) assert.deepEqual(classesOf(entry), ["pl-[2ch]", "-indent-[2ch]"])
  cleanup()
  const list = { key: "allow_recursion", old: ["10.0.0.0/8"], new: ["10.0.0.0/8", "!10.9.0.0/16"], restart: false }
  const access = await opened([list], null, "node")
  assert.equal(entries(access).length, 3, "both values of the access list show their entries")
  for (const entry of entries(access)) assert.deepEqual(classesOf(entry), ["pl-[2ch]", "-indent-[2ch]"])
})

// The class goes through the prop entry of ValueView, so the viewer and the conflict view keep
// their entries plain.
test("the entries of a list keep no indent for a viewer and in a conflict", () => {
  const field = ruled("server", "forwarders")
  const value = ["192.0.2.1", "192.0.2.9"]
  const props = {
    field,
    value,
    input: inputOf(field, value),
    changed: false,
    error: undefined,
    onInput: () => undefined,
  }
  const viewer = render(<Setting {...props} writer={false} />)
  // The entries: each span inside the span of a list.
  const plain = () => [...document.querySelectorAll("span.break-all.flex-col > span")]
  assert.equal(plain().length, 2)
  assert.deepEqual(
    plain().map((span) => span.getAttribute("class")),
    [null, null],
  )
  viewer.unmount()
  const conflict = { key: "forwarders", mine: "192.0.2.7", revision: 42, pick: null }
  render(<Setting {...props} writer conflict={conflict} onPick={() => undefined} />)
  const shown = plain()
  // The two entries of theirs and the one of the user.
  assert.equal(shown.length, 3, "the conflict does not show both values")
  assert.deepEqual(
    shown.map((span) => span.getAttribute("class")),
    [null, null, null],
  )
})

// The form gives the review its fields with their rules, so a set shows
// its old and its new words in the order of the schema, not in the
// order of the file.
test("the review of a page shows the words of a set in the order of the schema", async () => {
  const user = userEvent.setup()
  serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/node" && request.method === "GET") {
      return json({ outbound_proxy_for: ["updates", "acme"] }, 200, { etag: serverTag(41) })
    }
    if (path === "/api/node/check") {
      return json({ results_owed: false, revision: 41, unchanged: false, waits_for_restart: [] })
    }
    return undefined
  })
  const { queryClient } = renderPage(() => <SettingsForm file="node" />, {
    route: "settings/node",
    at: "/settings/node/",
  })
  await documentSettled(queryClient, "loaded")
  const choice = (word: string) => String(english(`settingsFields.node.outbound_proxy_for.choices.${word}`))
  await user.click(await screen.findByRole("checkbox", { name: choice("blocklists") }))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  const table = await screen.findByRole("table")
  const spansOf = () =>
    within(table)
      .getAllByRole("cell")
      .map((cell) => [...cell.querySelectorAll("span span")])
  await waitFor(() => assert.equal(spansOf().length, 2))
  const cells = spansOf()
  assert.deepEqual(
    cells.map((spans) => spans.map((span) => span.textContent)),
    [
      [choice("acme"), choice("updates")],
      [choice("blocklists"), choice("acme"), choice("updates")],
    ],
  )
})
