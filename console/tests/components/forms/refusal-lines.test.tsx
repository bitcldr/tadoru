// RefusalLines and ListsReview of components/forms/list-parts.tsx, rendered: a refusal of a list
// shows the words of the server, then the file and the setting that it names, each with its label,
// so the two values never show as a bare line (03-design-system.md, "Words"). The review shows a
// refusal that names no line of its list that way, above the list. Each assert compares a text or
// a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ListsReview, RefusalLines } from "@/components/forms/list-parts"
import type { Problem } from "@/lib/api/problem"

const PROBLEM: Problem = {
  type: "about:blank",
  title: "The setting is not valid",
  status: 422,
  detail: "The address must start with https://.",
  file: "config/blocking.toml",
  setting: "sources.0.url",
}

// The pairs of the list of places, as label and value.
const placesOf = (root: ParentNode = document) =>
  [...root.querySelectorAll("dl > div")].map(
    (pair) => `${pair.querySelector("dt")?.textContent}: ${pair.querySelector("dd")?.textContent}`,
  )

test("a refusal shows its words, then its file and its setting with their labels", () => {
  render(<RefusalLines problem={PROBLEM} />)
  assert.deepEqual(placesOf(), ["File: blocking.toml", "Setting: sources.0.url"])
  // The words of the server come first, then the list of places.
  const words = screen.getByText("The address must start with https://.")
  const places = document.querySelector("dl")
  assert.equal(
    Boolean(places && words.compareDocumentPosition(places) & Node.DOCUMENT_POSITION_FOLLOWING),
    true,
    "the places are not after the words",
  )
})

test("a refusal that names no file and no setting shows no list of places", () => {
  render(<RefusalLines problem={{ ...PROBLEM, file: undefined, setting: undefined }} />)
  assert.equal(document.querySelector("dl") === null, true, "a list of places shows")
})

test("the review shows a refusal that names no line above its list, with its file and its setting", async () => {
  const user = userEvent.setup()
  render(
    <ListsReview
      groups={[{ changes: [{ kind: "add", key: "source-1", name: "ads" }] }]}
      about="Save changes sends blocking.toml."
      pickFirst="Pick a side first."
      ready
      conflict={false}
      stale={false}
      saving={false}
      unknown={false}
      refusal={{ problem: PROBLEM, key: null }}
      check={null}
      onOpen={() => undefined}
      onClose={() => undefined}
      finalFocus={() => true}
      onSave={() => Promise.resolve(false)}
    />,
  )
  await user.click(screen.getByRole("button", { name: "Review and save" }))
  const drawer = await screen.findByRole("dialog")
  assert.deepEqual(placesOf(drawer), ["File: blocking.toml", "Setting: sources.0.url"])
  const words = within(drawer).getByText("The address must start with https://.")
  const list = drawer.querySelector("ul")
  assert.equal(
    Boolean(list && words.compareDocumentPosition(list) & Node.DOCUMENT_POSITION_FOLLOWING),
    true,
    "the refusal is not above the list",
  )
})
