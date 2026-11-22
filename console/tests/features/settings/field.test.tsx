// The row of one setting, Setting of features/settings/field.tsx, rendered (ADR-088): "Not set" and
// the line after "Use the default" (showsNotSet and resetLine of lib/drafts/values.ts), the two
// columns of a wide row (ADR-025, ADR-067), the description of the input and the help in its popup,
// the rows of an access list and the boxes of a set (docs of "The New Settings"), and what a viewer
// sees. The tests of the settings form hold what the form gives the row: the mark of a change, the
// row of a refusal and the line of an inherited value. Each assert compares a text, a number or a
// boolean, never an element (06-typescript-style.md, "Tests").
import assert from "node:assert/strict"

import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { type ComponentProps, useState } from "react"
import { test, vi } from "vitest"

import { Setting } from "@/features/settings/field"
import { settingId } from "@/features/settings/find"
import { SettingsForm } from "@/features/settings/form"
import i18n from "@/i18n"
import { FIELDS, type Field } from "@/lib/drafts/fields"
import { rulesOf, withRules } from "@/lib/drafts/rules"
import { type Input, inputOf } from "@/lib/drafts/values"

import { english, json, problem, readFixture, serverTag } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const text = (field: Field, part: string) => String(english(`settingsFields.${field.file}.${field.key}.${part}`))

// The field with the rules of the schema of the fixture, as the form gives it.
function ruled(file: Field["file"], key: string): Field {
  const field = FIELDS.find((other) => other.file === file && other.key === key)
  assert.ok(field !== undefined, key)
  return withRules(field, rulesOf(readFixture(), file))
}

type Shown = Omit<ComponentProps<typeof Setting>, "input" | "onInput" | "changed" | "error"> & { start?: Input }

// A row that keeps its input as the form does, so a click changes what it shows. inputs keeps
// each input that the row gave.
function row(props: Shown) {
  const inputs: Input[] = []
  function Row() {
    const [input, setInput] = useState<Input>(props.start ?? inputOf(props.field, props.value))
    return (
      <Setting
        {...props}
        input={input}
        changed={false}
        error={undefined}
        onInput={(_, next) => {
          inputs.push(next)
          setInput(next)
        }}
      />
    )
  }
  return { ...render(<Row />), inputs }
}

// The group of the parts of an access list or of a set. The row is a group of the same name.
const inner = (field: Field) => {
  const groups = screen.getAllByRole("group", { name: text(field, "label") })
  assert.equal(groups.length, 2)
  const found = groups.find((group) => group.id === settingId(field))
  assert.ok(found !== undefined, "no group of the parts")
  return found
}
const textbox = (field: Field) => screen.getByRole("textbox", { name: text(field, "label") }) as HTMLInputElement
const classesOf = (element: Element | null | undefined) => element?.getAttribute("class")?.split(" ") ?? []

test("an input says Not set while the file leaves its value out, and not once it has a value", () => {
  const field = ruled("server", "forwarder_timeout_ms")
  const view = row({ field, value: undefined, writer: true })
  assert.equal(textbox(field).placeholder, words("settings.notSet"))
  view.unmount()
  row({ field, value: 500, writer: true })
  assert.equal(textbox(field).placeholder, "")
  assert.equal(textbox(field).value, "500")
})

test("Use the default of a field with no default says Not set, and that the save takes it out", async () => {
  const user = userEvent.setup()
  const field = ruled("server", "forwarder_timeout_ms")
  row({ field, value: 500, writer: true })
  await user.click(screen.getByRole("button", { name: words("settings.useDefault") }))
  assert.equal(textbox(field).value, "")
  assert.equal(textbox(field).placeholder, words("settings.notSet"))
  assert.equal(screen.queryByText(words("settings.goesToNotSet")) !== null, true)
  assert.equal(
    screen.queryByText(words("settings.goesToDefault")) === null,
    true,
    "the line of a field with a default shows",
  )
  await user.click(screen.getByRole("button", { name: words("settings.keepValue") }))
  assert.equal(textbox(field).value, "500")
})

test("Use the default of a field with a default shows the default, and says that the save puts it back", async () => {
  const user = userEvent.setup()
  const field = ruled("server", "max_retries")
  const { inputs } = row({ field, value: 5, writer: true })
  await user.click(screen.getByRole("button", { name: words("settings.useDefault") }))
  assert.deepEqual(inputs, [null])
  assert.equal(textbox(field).value, "2")
  assert.equal(textbox(field).placeholder, "")
  assert.equal(screen.queryByText(words("settings.goesToDefault")) !== null, true)
  assert.equal(
    screen.queryByText(words("settings.goesToNotSet")) === null,
    true,
    "the line of a field with no default shows",
  )
})

// The parts of the row in the order of the page: the line of the label, the input, the short text.
function parts(field: Field) {
  const shown = screen.getByRole("group", { name: text(field, "label") })
  const [label, control, under] = [...shown.children]
  return { shown, label, control, under }
}

test("a wide row has the label and the short text on the left and the input on the right", () => {
  const field = ruled("server", "max_retries")
  row({ field, value: 2, writer: true })
  const { shown, label, control, under } = parts(field)
  assert.equal(classesOf(shown).includes("@4xl:grid-rows-[auto_1fr]"), true)
  for (const name of ["@4xl:col-start-1", "@4xl:row-start-1", "@4xl:self-start"]) {
    assert.equal(classesOf(label).includes(name), true, `the label has no ${name}`)
  }
  for (const name of ["@4xl:col-start-2", "@4xl:row-start-1", "@4xl:row-span-2"]) {
    assert.equal(classesOf(control).includes(name), true, `the input has no ${name}`)
  }
  const under_ = classesOf(under)
  assert.equal(under_.includes("@4xl:col-start-1") && under_.includes("@4xl:row-start-2"), true)
  assert.deepEqual(
    under_.filter((name) => name.startsWith("@4xl:col-span") || name.startsWith("@4xl:max-w")),
    [],
    "the short text leaves its column",
  )
  assert.equal(control?.contains(textbox(field)), true)
  assert.equal(under?.textContent?.includes(text(field, "short")), true)
})

// A switch is 18 px high, and the line of the label 24 px (HP-A-006).
test("a switch starts lower, so it meets the middle of the line of its label, and a viewer's value does not", () => {
  const field = ruled("server", "hedge")
  const view = row({ field, value: true, writer: true })
  assert.equal(classesOf(parts(field).control).includes("@4xl:pt-0.75"), true)
  view.unmount()
  row({ field, value: true, writer: false })
  assert.equal(classesOf(parts(field).control).includes("@4xl:pt-0.75"), false)
  const other = ruled("server", "max_retries")
  row({ field: other, value: 2, writer: true })
  assert.equal(classesOf(parts(other).control).includes("@4xl:pt-0.75"), false)
})

test("the label, its button, the input and the short text keep their order in the page", () => {
  const field = ruled("server", "max_retries")
  row({ field, value: 2, writer: true })
  const label = screen.getByText(text(field, "label"), { selector: "label" })
  const button = screen.getByRole("button", { name: words("settings.about", { label: text(field, "label") }) })
  const short = screen.getByText(text(field, "short"))
  // The button stays out of the label, so a click on the label still focuses the input.
  assert.equal(label.contains(button), false, "the button is in the label")
  const order = [label, button, textbox(field), short]
  for (const [index, element] of order.slice(1).entries()) {
    const before = order[index]
    assert.equal(
      Boolean(before && before.compareDocumentPosition(element) & Node.DOCUMENT_POSITION_FOLLOWING),
      true,
      `part ${index + 1} comes before part ${index}`,
    )
  }
})

test("the input is described by the short text and the limits, and the whole help shows only in its popup", async () => {
  const user = userEvent.setup()
  const field = ruled("server", "max_retries")
  row({ field, value: 2, writer: true })
  const described = document.getElementById(textbox(field).getAttribute("aria-describedby") ?? "")
  const lines = [...(described?.children ?? [])].map((line) => line.textContent)
  assert.equal(lines[0], text(field, "short"))
  assert.equal(lines.length, 2, "no line of the limits")
  assert.equal(screen.queryByText(text(field, "help")) === null, true, "the help shows outside its popup")
  const label = text(field, "label")
  await user.click(screen.getByRole("button", { name: words("settings.about", { label }) }))
  const popup = await screen.findByRole("dialog", { name: label })
  assert.equal(popup.textContent?.includes(text(field, "help")), true)
})

test("an inherited value is one more line under the limits, in the description of the input", () => {
  const field = ruled("server", "forwarder_timeout_ms")
  const inherited = {
    key: "settings.inherits",
    values: { label: "settingsFields.server.upstream_timeout_ms.label", value: 800, unit: "milliseconds" },
  }
  row({ field, value: undefined, writer: true, inherited })
  const described = document.getElementById(textbox(field).getAttribute("aria-describedby") ?? "")
  const lines = [...(described?.children ?? [])].map((line) => line.textContent)
  assert.equal(lines.length, 3)
  const upstream = String(english("settingsFields.server.upstream_timeout_ms.label"))
  assert.equal(lines[2], `Not set, so it takes the value of "${upstream}": 800 milliseconds.`)
})

// The rows of an access list (lib/drafts/access.ts): each part is named by rowNames, a refusal
// marks its rows, and Add an entry and Remove move the focus as addRow and removeRow say.
const access = () => ruled("node", "allow_recursion")
const entry = (number: number) => screen.getByRole("textbox", { name: words("settings.access.entry", { number }) })

test("an access list gives a writer a group of rows that the label names, and a viewer the value as lines", () => {
  const field = access()
  const value = ["10.0.0.0/8", "!10.9.0.0/16"]
  const view = row({ field, value, writer: true, refusal: "no", refusedAt: "allow_recursion[1]" })
  const group = inner(field)
  assert.equal(within(group).getAllByRole("textbox").length, 2)
  // The label names the group, not one input.
  assert.equal(screen.getByText(text(field, "label"), { selector: "label" }).getAttribute("for"), null)
  // The refusal names the second entry, so only that row has the mark.
  assert.deepEqual(
    [1, 2].map((number) => entry(number).getAttribute("aria-invalid")),
    [null, "true"],
  )
  for (const number of [1, 2]) {
    assert.equal(screen.queryAllByRole("combobox", { name: words("settings.access.action", { number }) }).length, 1)
    assert.equal(screen.queryAllByRole("button", { name: words("settings.access.removeEntry", { number }) }).length, 1)
  }
  // Under 24rem of form, Remove keeps its icon alone, and its name stays "Remove entry 1".
  const remove = screen.getByRole("button", { name: words("settings.access.removeEntry", { number: 1 }) })
  const shown = remove.querySelector("span")
  assert.equal(shown?.textContent, words("settings.access.remove"))
  assert.equal(classesOf(shown).includes("@max-sm:hidden"), true, "the word Remove shows on a narrow form")
  assert.equal(classesOf(remove.querySelector("svg")).includes("@sm:hidden"), true, "the icon shows on a wide form")
  assert.equal(
    document
      .getElementById(group.getAttribute("aria-describedby") ?? "")
      ?.textContent?.startsWith(text(field, "short")),
    true,
  )
  view.unmount()
  row({ field, value, writer: false })
  assert.equal(screen.queryAllByRole("textbox").length, 0)
  // Each entry is a line of its own: "Allow 10.0.0.0/8", then "Deny 10.9.0.0/16".
  const lines = [...(screen.getByText("10.9.0.0/16").parentElement?.parentElement?.children ?? [])]
  const plain = (key: string, entry: string) => words(key, { entry }).replace(/<\/?entry>/g, "")
  assert.deepEqual(
    lines.map((line) => line.textContent),
    [plain("settings.access.line.allow", "10.0.0.0/8"), plain("settings.access.line.deny", "10.9.0.0/16")],
  )
})

test("Add an entry focuses the new row, and Remove the next row or Add an entry after the last", async () => {
  const user = userEvent.setup()
  row({ field: access(), value: ["10.0.0.0/8", "192.168.0.0/16"], writer: true })
  await user.click(screen.getByRole("button", { name: words("settings.access.add") }))
  await waitFor(() => assert.equal(document.activeElement === entry(3), true, "the new row has no focus"))
  await user.click(screen.getByRole("button", { name: words("settings.access.removeEntry", { number: 1 }) }))
  await waitFor(() => assert.equal(document.activeElement === entry(1), true, "the next row has no focus"))
  assert.equal((entry(1) as HTMLInputElement).value, "192.168.0.0/16")
  await user.click(screen.getByRole("button", { name: words("settings.access.removeEntry", { number: 2 }) }))
  const add = screen.getByRole("button", { name: words("settings.access.add") })
  await waitFor(() => assert.equal(document.activeElement === add, true, "Add an entry has no focus"))
})

// The boxes of a set: each closed word of the schema, then a word of the value that the schema does
// not list, in the mono face. A click on a box goes through toggleWord, in the order of the schema.
test("a set gives a writer a group of check boxes that the label names, one for each word", async () => {
  const user = userEvent.setup()
  const field = ruled("node", "outbound_proxy_for")
  const { inputs } = row({ field, value: ["acme", "later"], writer: true })
  const group = inner(field)
  assert.equal(screen.getByText(text(field, "label"), { selector: "label" }).getAttribute("for"), null)
  // The group is described by the short text of the row.
  const described = document.getElementById(group.getAttribute("aria-describedby") ?? "")
  assert.equal(described?.textContent?.startsWith(text(field, "short")), true, "the group has no description")
  const boxes = within(group).getAllByRole("checkbox")
  const choice = (word: string) => String(english(`settingsFields.node.outbound_proxy_for.choices.${word}`))
  // Each box and its label share a line.
  const names = boxes.map((box) => box.parentElement?.textContent)
  assert.deepEqual(names, [...["blocklists", "acme", "updates", "forwarders"].map(choice), "later"])
  assert.equal(screen.getByText("later").className, "font-mono")
  assert.deepEqual(
    boxes.map((box) => box.getAttribute("aria-checked")),
    ["false", "true", "false", "false", "true"],
  )
  // No group with no name inside the group of the set (PX-A-001).
  assert.equal(within(group).queryAllByRole("group").length, 0)
  await user.click(screen.getByRole("checkbox", { name: choice("blocklists") }))
  assert.deepEqual(inputs, ["blocklists\nacme\nlater"])
})

test("a viewer sees the words of each pick of a set, and an empty set says None picked", () => {
  const field = ruled("node", "outbound_proxy_for")
  const view = row({ field, value: ["updates", "acme"], writer: false })
  const choice = (word: string) => String(english(`settingsFields.node.outbound_proxy_for.choices.${word}`))
  assert.equal(screen.queryAllByRole("checkbox").length, 0)
  const shown = screen.getByText(choice("acme")).parentElement?.textContent
  assert.equal(shown, `${choice("acme")}${choice("updates")}`)
  view.unmount()
  row({ field, value: [], writer: false })
  assert.equal(screen.queryByText(words("settings.set.none")) !== null, true)
})

// What the form gives each row, on the pages of the settings: the mark of a change from changedKeys
// (CA-A2-002), the row that a refusal names, and the line of an inherited value from
// inheritedPhrase. The server holds the file of the page, and a PATCH gives refusal where a test
// sets one.
function playFile(file: "server" | "node", start: Record<string, unknown>) {
  const server = { refusal: null as Response | null }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === `/api/${file}` && request.method === "GET") return json(start, 200, { etag: serverTag(41) })
    if (path === `/api/${file}` && request.method === "PATCH" && server.refusal !== null) return server.refusal
    if (path === `/api/${file}/check`) {
      return json({ results_owed: false, revision: 41, unchanged: false, waits_for_restart: [] })
    }
    return undefined
  })
  return { server, calls }
}

async function page(file: "server" | "node", start: Record<string, unknown>) {
  const played = playFile(file, start)
  const at = file === "server" ? "dns" : "node"
  const { queryClient } = renderPage(() => <SettingsForm file={file} />, {
    route: `settings/${at}`,
    at: `/settings/${at}/`,
  })
  await documentSettled(queryClient, "loaded")
  return played
}

// The name of the row: its label, and ", Changed" after it while it holds a change.
const rowName = (field: Field) =>
  document.getElementById(`${settingId(field)}-row`)?.textContent?.includes(`, ${words("settings.changed")}`)

// The row of "Who can use the resolver" and an entry in it. The page has other access lists.
const listRow = () => document.getElementById(`${settingId(access())}-row`) as HTMLElement
const listEntry = (number: number) =>
  within(listRow()).getByRole("textbox", { name: words("settings.access.entry", { number }) }) as HTMLInputElement

test("a row has the mark of a change only where changedKeys finds one, so an empty row alone gives none", async () => {
  const user = userEvent.setup()
  const field = access()
  await page("node", { allow_recursion: ["10.0.0.0/8"] })
  await waitFor(() => assert.equal(listRow() !== null, true))
  assert.equal(rowName(field), false)
  await user.click(within(listRow()).getByRole("button", { name: words("settings.access.add") }))
  await waitFor(() => assert.equal(document.activeElement === listEntry(2), true))
  assert.equal(rowName(field), false, "an empty row gives the mark of a change")
  await user.type(listEntry(2), "192.0.2.0/24")
  await waitFor(() => assert.equal(rowName(field), true))
})

test("a refusal that names one entry of an access list marks that row alone", async () => {
  const user = userEvent.setup()
  const played = await page("node", { allow_recursion: ["10.0.0.0/8"] })
  await waitFor(() => assert.equal(listRow() !== null, true))
  await user.click(within(listRow()).getByRole("button", { name: words("settings.access.add") }))
  await user.type(listEntry(2), "192.0.2.0/24")
  played.server.refusal = problem(422, {
    type: "urn:tadoru:problem:invalid-setting",
    title: "Invalid setting",
    detail: "allow_recursion[1] is not a network",
    setting: "allow_recursion[1]",
  })
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  await user.click(await screen.findByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(callsTo(played.calls, "PATCH", "/api/node").length, 1))
  await waitFor(() => assert.equal(listEntry(2).getAttribute("aria-invalid"), "true"))
  assert.equal(listEntry(1).getAttribute("aria-invalid"), null)
})

test("a field that the file leaves out names the value that it takes from another setting", async () => {
  const field = ruled("server", "forwarder_timeout_ms")
  await page("server", { forwarder_timeout_ms: null, upstream_timeout_ms: 800 })
  const input = await screen.findByRole("textbox", { name: text(field, "label") })
  const described = document.getElementById(input.getAttribute("aria-describedby") ?? "")
  const upstream = String(english("settingsFields.server.upstream_timeout_ms.label"))
  assert.equal(
    described?.lastElementChild?.textContent,
    `Not set, so it takes the value of "${upstream}": 800 milliseconds.`,
  )
})

// A field whose help is its short text alone has no button of help. No field of today has such
// words, so the test gives a field of its own.
test("a row whose help is its short text has no button of help", () => {
  i18n.addResourceBundle(
    "en",
    "common",
    {
      settingsFields: {
        server: { only_short: { label: "Only short", short: "The same words.", help: "The same words." } },
      },
    },
    true,
    true,
  )
  const field: Field = {
    key: "only_short",
    file: "server",
    section: "upstreams",
    kind: "text",
    restart: false,
    readOnly: false,
  }
  row({ field, value: "x", writer: true })
  assert.equal(screen.queryAllByRole("button", { name: words("settings.about", { label: "Only short" }) }).length, 0)
  assert.equal(screen.getByRole("textbox", { name: "Only short" }).getAttribute("aria-describedby") !== null, true)
})

// The button of help opens on a tap, a click or a key, and never on a pointer that rests on it
// (decision 536). Fake timers that move with the clock, so a hover of user-event ends.
test("a pointer that rests on the button of help of a row opens nothing", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  const field = ruled("server", "max_retries")
  row({ field, value: 2, writer: true })
  await user.hover(screen.getByRole("button", { name: words("settings.about", { label: text(field, "label") }) }))
  await act(() => vi.advanceTimersByTimeAsync(10_000))
  const open = screen.queryByRole("dialog") !== null
  vi.useRealTimers()
  assert.equal(open, false, "a resting pointer opens the help")
})
