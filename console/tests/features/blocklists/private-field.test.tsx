// "Reach an address inside your network" of the source form of features/blocklists/source-dialog.tsx:
// a switch for an admin, and its value as text for every other role, with no disabled switch in
// its place. It stands under the web address, and only while the list is at a web address. Each
// assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { SourceDialog } from "@/features/blocklists/source-dialog"
import type { Entry } from "@/lib/drafts/list-changes"

import { english } from "../../helpers.ts"
import { session } from "../../page-mocks.tsx"

vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))

const LABEL = String(english("blocklists.dialog.private"))
const HELP = String(english("blocklists.dialog.help.private"))
const nothing = () => undefined

afterEach(() => {
  session.role = "admin"
})

function open(entry?: Entry, onDone: (entry: Entry) => void = nothing) {
  render(<SourceDialog open entry={entry} added={false} base={entry} taken={[]} onClose={nothing} onDone={onDone} />)
  return screen.findByRole("dialog")
}

// The labels and titles of the fields of the drawer, in the order of the page.
const fieldNames = (drawer: HTMLElement) =>
  [...drawer.querySelectorAll('[data-slot="field-label"]')].map((label) => label.textContent ?? "")

test("an admin turns the reach on with a switch under the web address, and Done sends private true", async () => {
  const user = userEvent.setup()
  const done: Entry[] = []
  const drawer = await open(undefined, (entry) => done.push(entry))
  const names = fieldNames(drawer)
  assert.equal(names.indexOf(LABEL), names.indexOf("Web address") + 1, names.join(" / "))
  const reach = within(drawer).getByRole("switch", { name: LABEL })
  assert.equal(reach.getAttribute("aria-checked"), "false")
  assert.equal(document.getElementById(reach.getAttribute("aria-describedby") ?? "")?.textContent, HELP)
  await user.type(within(drawer).getByRole("textbox", { name: "Name" }), "nas")
  await user.type(within(drawer).getByRole("textbox", { name: "Web address" }), "https://nas.home.arpa/block.txt")
  await user.click(reach)
  await user.click(within(drawer).getByRole("button", { name: "Done" }))
  assert.deepEqual(done, [{ id: "nas", url: "https://nas.home.arpa/block.txt", private: true }])
})

test("for a file of the config root, the switch of an admin stays in place, disabled, and names the help of the place", async () => {
  const user = userEvent.setup()
  const done: Entry[] = []
  const drawer = await open(undefined, (entry) => done.push(entry))
  await user.click(within(drawer).getByRole("switch", { name: LABEL }))
  await user.click(within(drawer).getByRole("combobox", { name: "Where the list is" }))
  await user.click(await screen.findByRole("option", { name: "A file in the config root" }))
  const reach = within(drawer).getByRole("switch", { name: LABEL })
  await waitFor(() => assert.equal(reach.hasAttribute("disabled") || reach.hasAttribute("data-disabled"), true))
  assert.equal(reach.closest('[data-slot="field"]')?.hasAttribute("data-disabled"), true)
  const described = (reach.getAttribute("aria-describedby") ?? "").split(" ")
  assert.deepEqual(
    described.map((each) => document.getElementById(each)?.textContent),
    [HELP, String(english("blocklists.dialog.help.where"))],
  )
  // The inputs keep the switch, and a path sends no private.
  assert.equal(reach.getAttribute("aria-checked"), "true")
  await user.type(within(drawer).getByRole("textbox", { name: "Name" }), "mine")
  await user.type(within(drawer).getByRole("textbox", { name: "File" }), "lists/mine.txt")
  await user.click(within(drawer).getByRole("button", { name: "Done" }))
  assert.deepEqual(done, [{ id: "mine", path: "lists/mine.txt" }])
})

test("an operator changes another field of a marked list, and the entry keeps private true", async () => {
  session.role = "operator"
  const user = userEvent.setup()
  const done: Entry[] = []
  const entry = { id: "lan", url: "https://10.0.0.20/hosts.txt", private: true }
  const drawer = await open(entry, (each) => done.push(each))
  await user.type(within(drawer).getByRole("textbox", { name: "Read every" }), "6")
  await user.click(within(drawer).getByRole("button", { name: "Done" }))
  assert.deepEqual(done, [{ ...entry, refresh_hours: 6 }])
})

test("an operator reads the reach as text, with its help, and gets no switch", async () => {
  session.role = "operator"
  const drawer = await open({ id: "lan", url: "https://10.0.0.20/hosts.txt", private: true })
  assert.equal(within(drawer).queryAllByRole("switch", { name: LABEL }).length, 0)
  const title = [...drawer.querySelectorAll('[data-slot="field-label"]')].find((item) => item.textContent === LABEL)
  assert.ok(title, "the form has no title of the reach")
  const field = title.closest('[data-slot="field"]')
  assert.equal(field?.querySelector("p")?.textContent, "On")
  assert.equal(field?.querySelector('[data-slot="field-description"]')?.textContent, HELP)
  assert.equal(field?.querySelectorAll("button, input, [role=switch]").length, 0)
})

test("an operator reads Off for a list that does not reach inside", async () => {
  session.role = "operator"
  const drawer = await open({ id: "ads", url: "https://lists.example/ads.txt", private: null })
  const title = [...drawer.querySelectorAll('[data-slot="field-label"]')].find((item) => item.textContent === LABEL)
  assert.equal(title?.closest('[data-slot="field"]')?.querySelector("p")?.textContent, "Off")
})
