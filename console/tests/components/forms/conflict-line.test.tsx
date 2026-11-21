// ConflictLine of components/forms/list-parts.tsx: the line above a list that waits for a pick
// after a newer read came over its edits (ADR-043). The three list pages draw it with the words
// of their own file and one pair of buttons, lists.keepMine and lists.takeTheirs (UI-2).
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ConflictLine } from "@/components/forms/list-parts"

const MESSAGE = "Another change of clients.toml came first, in revision 7."

test("the line says what came first, in a status, with both buttons", () => {
  render(<ConflictLine message={MESSAGE} revision={7} onPick={() => undefined} />)
  const line = screen.getByRole("status")
  assert.equal(line.querySelector("p")?.textContent, MESSAGE)
  const buttons = screen.getAllByRole("button").map((button) => button.textContent)
  assert.deepEqual(buttons, ["Keep your list", "Take the list of revision 7"])
})

test("each button picks its list", async () => {
  const user = userEvent.setup()
  const picks: string[] = []
  render(<ConflictLine message={MESSAGE} revision={7} onPick={(pick) => picks.push(pick)} />)
  await user.click(screen.getByRole("button", { name: "Keep your list" }))
  await user.click(screen.getByRole("button", { name: "Take the list of revision 7" }))
  await user.click(screen.getByRole("button", { name: "Keep your list" }))
  assert.deepEqual(picks, ["mine", "theirs", "mine"])
})
