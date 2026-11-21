// ColumnLayout of components/forms/column-layout.tsx, rendered: it takes its classes from
// columnClasses of lib/columns.ts, and the class of the caller comes last, so it adds a gap or a
// cap of the one column. The rule of the classes is in tests/lib/columns.test.ts.
// Each assert compares a text.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import { test } from "vitest"

import { ColumnLayout } from "@/components/forms/column-layout"
import { columnClasses } from "@/lib/columns"
import { cn } from "@/lib/utils"

test("ColumnLayout takes the classes of its count, then the classes of the caller", () => {
  render(
    <ColumnLayout columns={2} className="gap-x-12" data-testid="layout">
      <p>One</p>
    </ColumnLayout>,
  )
  const layout = screen.getByTestId("layout")
  assert.equal(layout.className, cn(columnClasses(2), "gap-x-12"))
  assert.equal(layout.textContent, "One")
})

test("ColumnLayout with no class of the caller has the classes of its count alone", () => {
  render(<ColumnLayout columns={3} data-testid="layout" />)
  assert.equal(screen.getByTestId("layout").className, columnClasses(3))
})
