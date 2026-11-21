// SwitchField of components/forms/switch-field.tsx: a switch with its label and its help beside it
// (ADR-086), with the look of its box. The forms that use it are in switch-field-forms.test.tsx.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test } from "vitest"

import { SwitchField } from "@/components/forms/switch-field"

// Each assert compares a text, never an element. A failed assert prints its values, and an
// element of happy-dom is too large to print.

// A form that holds the state of the switch, as the forms of the console do.
function Form({ help, onChange }: { help?: string; onChange?: (on: boolean) => void }) {
  const [checked, setChecked] = useState(false)
  return (
    <SwitchField
      id="blocking"
      label="Blocking"
      help={help}
      checked={checked}
      onCheckedChange={(on) => {
        setChecked(on)
        onChange?.(on)
      }}
    />
  )
}

test("the switch takes its label as its name, and its help as its description", () => {
  render(<Form help="Blocks the names of the lists." />)
  const described = screen.getByRole("switch", { name: "Blocking", description: "Blocks the names of the lists." })
  assert.equal(described.getAttribute("aria-checked"), "false")
})

test("a switch with no help has no description", () => {
  render(<Form />)
  const toggle = screen.getByRole("switch", { name: "Blocking" })
  assert.equal(toggle.getAttribute("aria-describedby"), null)
  assert.equal(document.getElementById("blocking-help")?.textContent, undefined)
})

test("a click on the switch or on its label turns it on, then off", async () => {
  const user = userEvent.setup()
  const changes: boolean[] = []
  render(<Form onChange={(on) => changes.push(on)} />)
  await user.click(screen.getByRole("switch", { name: "Blocking" }))
  assert.equal(screen.getByRole("switch", { name: "Blocking" }).getAttribute("aria-checked"), "true")
  await user.click(screen.getByText("Blocking"))
  assert.equal(screen.getByRole("switch", { name: "Blocking" }).getAttribute("aria-checked"), "false")
  assert.deepEqual(changes, [true, false])
})

test("Space on the focused switch turns it on", async () => {
  const user = userEvent.setup()
  render(<Form />)
  await user.tab()
  assert.equal(document.activeElement?.getAttribute("role"), "switch")
  assert.equal(document.activeElement?.getAttribute("aria-checked"), "false")
  await user.keyboard(" ")
  assert.equal(screen.getByRole("switch", { name: "Blocking" }).getAttribute("aria-checked"), "true")
})

// The switch sits in the middle of a box as high as the first line of its label: the box and the
// line are both 1.25rem high, so their middles meet. The label and the help stand after the
// switch, in one column, so the help starts under the label (03-design-system.md, "Layout").
test("the switch sits in a box as high as the first line of its label, and the help starts under the label", () => {
  render(<Form help="Blocks the names of the lists." />)
  const toggle = screen.getByRole("switch", { name: "Blocking" })
  const box = toggle.parentElement
  const label = screen.getByText("Blocking")
  const help = screen.getByText("Blocks the names of the lists.")
  assert.equal(box?.className, "flex h-5 shrink-0 items-center")
  assert.equal(label.classList.contains("leading-5"), true)
  assert.equal(box?.closest('[data-slot="field"]')?.getAttribute("data-orientation"), "horizontal")
  assert.equal(label.parentElement === help.parentElement, true, "the label and the help are not in one column")
  assert.equal(label.parentElement?.getAttribute("data-slot"), "field-content")
  assert.equal(box?.nextElementSibling === label.parentElement, true, "the label does not follow the switch")
})
