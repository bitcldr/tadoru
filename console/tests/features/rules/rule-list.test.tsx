// The target of RuleRows of features/rules/rule-list.tsx, rendered: the list scrolls to the row
// that a refusal names, and the render that draws it moves the focus to its menu button, with no
// wait of frames (UI-9). The row comes through useFocusTarget of the page.
import assert from "node:assert/strict"

import { render, screen, waitFor } from "@testing-library/react"
import { useState } from "react"
import { test, vi } from "vitest"

import { RuleRows, type RowTarget, type TargetOutcome } from "@/features/rules/rule-list"
import { useFocusTarget } from "@/hooks/use-focus-target"
import type { Row } from "@/lib/drafts/lists-draft"

const rowsOf = (count: number): Row[] =>
  Array.from({ length: count }, (_, index) => ({
    key: `rule-${index + 1}`,
    entry: { name: `name-${index + 1}.example` },
    mark: null,
  }))

// The page: its focus targets, and the target until the list ends it.
function Page({ rows, start, actions = true }: { rows: Row[]; start: RowTarget; actions?: boolean }) {
  const focus = useFocusTarget()
  const [target, setTarget] = useState<RowTarget | null>(start)
  const [outcomes, setOutcomes] = useState<TargetOutcome[]>([])
  return (
    <>
      <RuleRows
        list="block"
        rows={rows}
        label="Blocked names"
        filter=""
        target={target}
        focus={focus}
        onTarget={(outcome) => {
          setOutcomes((old) => [...old, outcome])
          setTarget(null)
        }}
        actions={
          actions
            ? (row) => <button type="button" data-focus="menu" aria-label={`Actions of ${String(row.entry.name)}`} />
            : undefined
        }
      />
      <output aria-label="Outcomes">{outcomes.join(" ")}</output>
    </>
  )
}

// happy-dom lays out nothing, so the box of the list gets the height of a screen, as in a browser.
function screenHeight() {
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(400)
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(800)
}

const outcomes = () => screen.getByRole("status", { name: "Outcomes" }).textContent

test("a row that shows takes the focus at once, and the target ends", async () => {
  screenHeight()
  render(<Page rows={rowsOf(5)} start={{ key: "rule-3", seq: 1 }} />)
  await waitFor(() => assert.equal(outcomes(), "focused"))
  assert.equal(document.activeElement?.getAttribute("aria-label"), "Actions of name-3.example")
})

test("a row far down the list takes the focus once the scroll draws it", async () => {
  screenHeight()
  render(<Page rows={rowsOf(400)} start={{ key: "rule-300", seq: 1 }} />)
  await waitFor(() => assert.equal(outcomes(), "focused"))
  assert.equal(document.activeElement?.getAttribute("aria-label"), "Actions of name-300.example")
})

test("a row that the list does not hold, or a row with no control, ends as missing", async () => {
  screenHeight()
  const { unmount } = render(<Page rows={rowsOf(5)} start={{ key: "rule-9", seq: 1 }} />)
  await waitFor(() => assert.equal(outcomes(), "missing"))
  unmount()
  render(<Page rows={rowsOf(5)} start={{ key: "rule-2", seq: 1 }} actions={false} />)
  await waitFor(() => assert.equal(outcomes(), "missing"))
  assert.equal(document.activeElement?.tagName, "BODY")
})
