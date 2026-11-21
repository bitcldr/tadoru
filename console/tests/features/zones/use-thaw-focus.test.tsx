// useThawFocus of features/zones/use-thaw-focus.ts, rendered: a read that freezes the zone takes
// "Edit" away, and the focus that "Edit" held goes to the line "Thaw the zone first." (ZN-A-002).
// The hook finds both controls through useFocusTarget (UI-9).
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import type { TransfersEdit } from "@/features/zones/transfers"
import { useThawFocus } from "@/features/zones/use-thaw-focus"

// A panel as ns-ttl-panel.tsx and transfers-panel.tsx draw it: "Edit", or the line in its place.
// "Close" stands for the drawer, which gives the focus to finalFocus as it closes.
function Panel({ name, edit }: { name: string; edit: TransfersEdit }) {
  const { thaw, editButton, finalFocus } = useThawFocus(edit)
  const close = () => {
    const to = finalFocus()
    if (to instanceof HTMLElement) to.focus()
  }
  return (
    <>
      {edit === "edit" ? <button ref={editButton} type="button">{`Edit ${name}`}</button> : null}
      {edit === "thawFirst" ? <p ref={thaw} tabIndex={-1}>{`Thaw the zone first (${name}).`}</p> : null}
      <button type="button" onClick={close}>{`Close ${name}`}</button>
    </>
  )
}

function Page({ edit }: { edit: TransfersEdit }) {
  return (
    <>
      <Panel name="transfers" edit={edit} />
      <Panel name="servers" edit={edit} />
    </>
  )
}

const focused = () => document.activeElement?.textContent

test("the freeze moves the focus from Edit to the line of its own panel alone", async () => {
  const user = userEvent.setup()
  const { rerender } = render(<Page edit="edit" />)
  await user.click(screen.getByRole("button", { name: "Edit servers" }))
  assert.equal(focused(), "Edit servers")
  rerender(<Page edit="thawFirst" />)
  assert.equal(focused(), "Thaw the zone first (servers).")
})

test("the focus after the drawer goes to Edit, or to the line where the read took Edit away", async () => {
  const user = userEvent.setup()
  const { rerender } = render(<Page edit="edit" />)
  await user.click(screen.getByRole("button", { name: "Close transfers" }))
  assert.equal(focused(), "Edit transfers")
  rerender(<Page edit="thawFirst" />)
  await user.click(screen.getByRole("button", { name: "Close transfers" }))
  assert.equal(focused(), "Thaw the zone first (transfers).")
  rerender(<Page edit="none" />)
  await user.click(screen.getByRole("button", { name: "Close transfers" }))
  assert.equal(focused(), "Close transfers", "no control: the focus stays")
})
