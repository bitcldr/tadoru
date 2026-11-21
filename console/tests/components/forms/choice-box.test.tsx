// ChoiceBox of components/forms/choice-box.tsx, rendered: the console picks from a closed list with
// the shadcn Combobox, with its search box in the popup under a button that shows the choice
// (ADR-076). The scan that no page draws a native select stays in choice-box.test.ts. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test } from "vitest"

import { type Choice, ChoiceBox } from "@/components/forms/choice-box"
import { FormDrawer, FormDrawerBody } from "@/components/forms/form-drawer"
import { HelpTip } from "@/components/forms/help-tip"

const LEVELS: Choice[] = [
  { value: "debug", label: "Debug" },
  { value: "info", label: "Info" },
  { value: "warn", label: "Warn" },
]

// A field with its label, which keeps the value as the forms of the console do, and records each
// call back.
function Field({ calls, ariaLabel }: { calls: string[]; ariaLabel?: string }) {
  const [value, setValue] = useState("info")
  return (
    <>
      <label htmlFor="level">Log level</label>
      <ChoiceBox
        id="level"
        aria-label={ariaLabel}
        value={value}
        choices={LEVELS}
        onValueChange={(next) => {
          calls.push(next)
          setValue(next)
        }}
      />
    </>
  )
}

const popup = () => document.querySelector('[data-slot="combobox-content"]')
const options = () => screen.queryAllByRole("option").map((option) => option.textContent)

test("the button shows the choice at the weight of a field, and opens the list with its search box", async () => {
  const user = userEvent.setup()
  render(<Field calls={[]} />)
  const button = screen.getByRole("combobox", { name: "Log level" })
  assert.equal(button.tagName, "BUTTON")
  const shown = screen.getAllByText("Info").find((each) => each.getAttribute("aria-hidden") !== "true")
  assert.equal(shown?.closest(".grid")?.classList.contains("font-normal"), true)
  await user.click(button)
  await screen.findByRole("listbox")
  assert.equal(popup()?.getAttribute("aria-label"), "Log level")
  assert.deepEqual(options(), ["Debug", "Info", "Warn"])
  const search = screen.getByRole("combobox", { name: "Search Log level" })
  assert.equal(popup()?.contains(search), true, "the search box is outside the popup")
  assert.equal(search.getAttribute("placeholder"), "Search")
})

test("the search box keeps the choices that match, and says so where none does", async () => {
  const user = userEvent.setup()
  render(<Field calls={[]} />)
  await user.click(screen.getByRole("combobox", { name: "Log level" }))
  const search = await screen.findByRole("combobox", { name: "Search Log level" })
  await user.type(search, "wa")
  await waitFor(() => assert.deepEqual(options(), ["Warn"]))
  await user.clear(search)
  await user.type(search, "zzz")
  await waitFor(() => assert.equal(popup()?.textContent?.includes("No choice matches."), true))
  assert.deepEqual(options(), [])
})

test("a pick of a new choice calls back with its value once, and a pick of the same choice calls nothing", async () => {
  const user = userEvent.setup()
  const calls: string[] = []
  render(<Field calls={calls} />)
  const button = screen.getByRole("combobox", { name: "Log level" })
  await user.click(button)
  await user.click(await screen.findByRole("option", { name: "Info" }))
  await user.click(button)
  await user.click(await screen.findByRole("option", { name: "Warn" }))
  assert.deepEqual(calls, ["warn"])
  await waitFor(() => assert.equal(button.textContent?.startsWith("Warn"), true))
})

// The shadcn popup is 1.75rem wider than its button, and a minimum width wins over the maximum of
// the screen. A popup wider than a phone widens the page, so the list stays in the screen.
test("the list of a choice box is never wider than the screen", async () => {
  const user = userEvent.setup()
  render(<Field calls={[]} />)
  await user.click(screen.getByRole("combobox", { name: "Log level" }))
  await screen.findByRole("listbox")
  const width = "min-w-[min(max(var(--anchor-width),12rem),var(--available-width))]"
  assert.equal(popup()?.classList.contains(width), true)
})

// The aria-label of the button comes first, as for Allow or Deny of an access list.
test("the popup and its search box take the name of the button before the words of its label", async () => {
  const user = userEvent.setup()
  render(<Field calls={[]} ariaLabel="Level of the log" />)
  await user.click(screen.getByRole("combobox", { name: "Level of the log" }))
  await screen.findByRole("listbox")
  assert.equal(popup()?.getAttribute("aria-label"), "Level of the log")
  assert.equal(screen.queryAllByRole("combobox", { name: "Search Level of the log" }).length, 1)
})

// A form drawer gives its first field the focus as it opens, past the info button of a label.
// A choice box is a field.
test("a choice box that is the first field of a form drawer takes the focus as it opens", async () => {
  render(
    <FormDrawer open title="Edit the log" onClose={() => undefined}>
      <form>
        <FormDrawerBody>
          <HelpTip label="Log level" help="How much the server writes." about="About Log level" />
          <Field calls={[]} />
        </FormDrawerBody>
      </form>
    </FormDrawer>,
  )
  await waitFor(() =>
    assert.equal(document.activeElement?.getAttribute("role"), "combobox", "the focus is not on the box"),
  )
  assert.equal(document.activeElement?.textContent?.startsWith("Info"), true)
})
