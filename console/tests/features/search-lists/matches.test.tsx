// The cards of the matches of features/search-lists/matches.tsx, rendered. The
// closed line of a card has no header at any width, so each value that does not name itself has
// its label, with the words of the open card. The lead names itself, such as "Rule
// ads.example.com". Each assert compares a text or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import { test, vi } from "vitest"

import { Matches } from "@/features/search-lists/matches"
import type { SearchAnswer, SearchMatch } from "@/lib/api/search"

import { laterWord } from "../../helpers.ts"

vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))

const match = (parts: Partial<SearchMatch>): SearchMatch => ({
  action: "block",
  origin: "group",
  rule: "ads.example.com",
  effect: "unused",
  ...parts,
})

const ANSWER: SearchAnswer = {
  name: "ads.example.com",
  qtype: 28,
  client: "kids-tablet",
  group: "kids",
  bypass: "not-listed",
  policy: "applied",
  decision: "blocked",
  by: { action: "block", origin: "group", rule: "ads.example.com" },
  matches: [match({ effect: "decides" }), match({ rule: "example.com", effect: laterWord("shadowed") })],
}

// Each part of the closed line of a card that has a label, as "Label: value". The label is the
// text before the value in the part.
const closedLine = (card: HTMLElement) =>
  ["Action", "Effect", "Where"].map((label) => {
    const shown = within(card).queryByText(label)
    const part = shown?.parentElement?.textContent ?? ""
    return shown === null ? `${label}: (no label)` : `${label}: ${part.slice(String(shown.textContent).length)}`
  })

test("the closed line of a card labels its action, its effect and its place, as the open card does", () => {
  render(<Matches answer={ANSWER} tab="rules" onTab={() => undefined} />)
  const cards = screen.getAllByRole("button", { expanded: false })
  assert.equal(cards.length, 2)
  const [first] = cards
  assert.equal(first?.textContent?.startsWith("decides: "), true, first?.textContent ?? "")
  const line = closedLine(first as HTMLElement)
  assert.deepEqual(line, ["Action: Block", "Effect: Decides", "Where: Own rules of group kids"])
  // The open card names the same parts with the same words.
  const panel = document.getElementById(first?.getAttribute("aria-controls") ?? "")
  const terms = [...(panel?.querySelectorAll("dt") ?? [])].map((term) => term.textContent)
  assert.deepEqual(
    ["Action", "Effect", "Where"].filter((label) => !terms.includes(label)),
    [],
  )
})
