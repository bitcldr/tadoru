// The question before a destructive action, Ask of components/feedback/ask.tsx, rendered. These tests
// hold that one question runs one action, also for a second click while the question fades out, and
// that an action that is not ready runs nothing while Cancel still closes. Each assert compares a
// text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { act, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test } from "vitest"

import { Ask } from "@/components/feedback/ask"

import { english } from "../../helpers.ts"

function Asked({ ready, onConfirm }: { ready?: boolean; onConfirm: () => void }) {
  const [open, setOpen] = useState(true)
  return (
    <Ask
      open={open}
      onOpenChange={setOpen}
      question="Remove this record?"
      description="The record goes from the zone."
      action="Remove record"
      onConfirm={onConfirm}
      ready={ready}
    />
  )
}

// Two clicks in one act come before React renders the closed question, as a second click does while
// the question fades out in a browser. The test DOM has no fade, so a second click of user-event
// would find no button.
test("a second click on the action before the question goes runs nothing", async () => {
  let runs = 0
  render(<Asked onConfirm={() => runs++} />)
  const action = await screen.findByRole("button", { name: "Remove record" })
  act(() => {
    action.click()
    action.click()
  })
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  assert.equal(runs, 1)
})

test("an action that is not ready runs nothing, and Cancel still closes", async () => {
  const user = userEvent.setup()
  let runs = 0
  render(<Asked ready={false} onConfirm={() => runs++} />)
  const action = (await screen.findByRole("button", { name: "Remove record" })) as HTMLButtonElement
  assert.equal(action.disabled, true)
  await user.click(action)
  assert.equal(runs, 0)
  await user.click(screen.getByRole("button", { name: String(english("feedback.cancel")) }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  assert.equal(runs, 0)
})

test("a question without live keeps its description out of a status part", async () => {
  render(<Asked onConfirm={() => {}} />)
  await screen.findByText("The record goes from the zone.")
  assert.equal(screen.queryByRole("status") === null, true)
})
