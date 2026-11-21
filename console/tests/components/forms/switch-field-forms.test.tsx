// Task 8i of docs/07-parity/04-tools.md, rendered: the source form of Blocklists, the pattern form
// of Rules and the group form of Devices draw each switch with SwitchField, so each switch has its
// label as its name. A field that an on/off choice controls stands under that choice, and is
// disabled in place while the choice rules it out, so no field moves (ADR-086, decision 841). A
// disabled field names the help of the choice too, so a screen reader says why. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test } from "vitest"

import { SourceDialog } from "@/features/blocklists/source-dialog"
import { GroupForm } from "@/features/devices/group-form"
import { PatternDialog } from "@/features/rules/pattern-dialog"
import { makeQueryClient } from "@/lib/api/query-client"

import { serve } from "../../page-mocks.tsx"

const nothing = () => undefined

function withClient(children: ReactNode) {
  serve(() => new Response(null, { status: 404 }))
  return render(<QueryClientProvider client={makeQueryClient()}>{children}</QueryClientProvider>)
}

// The words of the description of a control, from the ids of its aria-describedby, in order.
const descriptionOf = (control: HTMLElement) =>
  (control.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent ?? `(no ${id})`)

// The labels of the drawer that follow the label of the first name, as many as the names, in the
// order of the page. So a label between two of them shows in the list.
const labelsFrom = (drawer: HTMLElement, names: string[]) => {
  const labels = [...drawer.querySelectorAll("label")].map((label) => label.textContent ?? "")
  const start = labels.indexOf(names[0] ?? "")
  return start < 0 ? [] : labels.slice(start, start + names.length)
}

// The count of the switches of the drawer, and the names of the list that name one of them.
const switchesOf = (drawer: HTMLElement, names: string[]) => [
  within(drawer).queryAllByRole("switch").length,
  ...names.filter((name) => within(drawer).queryAllByRole("switch", { name }).length === 1),
]

// The help of "What the list does", which a disabled "Its allow rules cancel" names too.
const ACTION_HELP =
  '"Block these names" blocks each name of the list. "Allow these names" answers each name of the list as usual, for each group that uses the list. Another list and your own blocked names do not change that. For example, a list of the names of shops that ads lists break.'

async function pick(user: ReturnType<typeof userEvent.setup>, box: HTMLElement, choice: string) {
  await user.click(box)
  await user.click(await screen.findByRole("option", { name: choice }))
  await waitFor(() => assert.equal(box.textContent?.startsWith(choice), true))
}

test("the source form: Exceptions stands under the action, and is disabled for an allowlist with the help of the action", async () => {
  const user = userEvent.setup()
  render(<SourceDialog open entry={undefined} added base={undefined} taken={[]} onClose={nothing} onDone={nothing} />)
  const drawer = await screen.findByRole("dialog", { name: "Add a list" })
  assert.deepEqual(labelsFrom(drawer, ["What the list does", "Its allow rules cancel"]), [
    "What the list does",
    "Its allow rules cancel",
  ])
  const action = within(drawer).getByRole("combobox", { name: "What the list does" })
  const exceptions = within(drawer).getByRole("combobox", { name: "Its allow rules cancel" })
  assert.equal(exceptions.hasAttribute("disabled"), false)
  assert.deepEqual(descriptionOf(action), [ACTION_HELP])
  assert.equal(descriptionOf(exceptions).includes(ACTION_HELP), false)
  await pick(user, action, "Allow these names")
  assert.equal(exceptions.hasAttribute("disabled"), true)
  assert.equal(descriptionOf(exceptions).at(-1), ACTION_HELP)
  // The row dims its label while disabled, as the Field of shadcn does.
  assert.equal(exceptions.closest('[data-slot="field"]')?.hasAttribute("data-disabled"), true)
  await pick(user, action, "Block these names")
  assert.equal(exceptions.hasAttribute("disabled"), false)
})

test("the source form draws each switch with SwitchField, named by its label", async () => {
  render(<SourceDialog open entry={undefined} added base={undefined} taken={[]} onClose={nothing} onDone={nothing} />)
  const drawer = await screen.findByRole("dialog", { name: "Add a list" })
  assert.deepEqual(switchesOf(drawer, ["Block the names under each name"]), [1, "Block the names under each name"])
})

test("the pattern form: Answer and the addresses stand under the action, and are disabled for an allow rule with its help", async () => {
  const user = userEvent.setup()
  withClient(<PatternDialog open entry={undefined} added onClose={nothing} onDone={nothing} />)
  const drawer = await screen.findByRole("dialog")
  const action = within(drawer).getByRole("combobox", { name: "What a match does" })
  const answer = within(drawer).getByRole("combobox", { name: "Answer" })
  await pick(user, answer, "The addresses below")
  const names = [
    "What a match does",
    "Answer",
    "IPv4 address",
    "IPv6 address",
    "Match the names that the pattern does not match",
  ]
  assert.deepEqual(labelsFrom(drawer, names), names)
  const actionHelp = "An allow rule takes no answer and no address."
  assert.deepEqual(descriptionOf(action), [actionHelp])
  await pick(user, action, "Allow")
  const v4 = within(drawer).getByRole("textbox", { name: "IPv4 address" })
  const v6 = within(drawer).getByRole("textbox", { name: "IPv6 address" })
  assert.deepEqual(
    [answer, v4, v6].map((control) => control.hasAttribute("disabled")),
    [true, true, true],
  )
  assert.deepEqual(
    [answer, v4, v6].map((control) => descriptionOf(control).at(-1)),
    [actionHelp, actionHelp, actionHelp],
  )
  assert.deepEqual(
    [answer, v4].map((control) => control.closest('[data-slot="field"]')?.hasAttribute("data-disabled")),
    [true, true],
  )
  // The inputs keep the answer while the action rules it out.
  assert.equal(answer.textContent?.startsWith("The addresses below"), true)
  await pick(user, action, "Block")
  assert.deepEqual(
    [answer, v4, v6].map((control) => control.hasAttribute("disabled")),
    [false, false, false],
  )
  assert.equal(descriptionOf(answer).includes(actionHelp), false)
})

test("the pattern form and the group form draw each switch with SwitchField, named by its label", async () => {
  const pattern = withClient(<PatternDialog open entry={undefined} added onClose={nothing} onDone={nothing} />)
  const invert = "Match the names that the pattern does not match"
  assert.deepEqual(switchesOf(await screen.findByRole("dialog"), [invert]), [1, invert])
  pattern.unmount()
  withClient(<GroupForm open entry={undefined} taken={[]} onClose={nothing} onDone={nothing} />)
  assert.deepEqual(switchesOf(await screen.findByRole("dialog"), ["Block for this group"]), [1, "Block for this group"])
})
