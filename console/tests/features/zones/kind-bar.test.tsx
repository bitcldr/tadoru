// KindBar of the Add panel: one bar of four parts, Primary, Stub, Catalog and Local root. A catalog
// zone and a local root each get the gray line that says what they hold, as the description of the
// radio group. Each assert
// compares a text or a count, never an element.
import assert from "node:assert/strict"
import { useState } from "react"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { KindBar } from "@/features/zones/kind-bar"
import type { NewZoneKind } from "@/lib/api/zones"

import { english } from "../../helpers.ts"

const kinds: NewZoneKind[] = []

function Host() {
  const [kind, setKind] = useState<NewZoneKind>("primary")
  const onChange = (next: NewZoneKind) => {
    kinds.push(next)
    setKind(next)
  }
  return <KindBar value={kind} onChange={onChange} />
}

test("the bar offers four kinds, and Catalog gives the line of a catalog zone", async () => {
  const user = userEvent.setup()
  render(<Host />)
  const group = screen.getByRole("radiogroup", { name: String(english("zones.kind")) })
  assert.deepEqual(
    screen.getAllByRole("radio").map((radio) => radio.closest("label")?.textContent),
    ["zones.kindWord.primary", "zones.kindWord.stub", "zones.kindWord.catalog", "zones.kindWord.localRoot"].map((key) =>
      english(key),
    ),
  )
  const line = String(english("zones.catalog.addLine"))
  assert.equal(screen.queryByText(line), null)
  await user.click(screen.getByText(String(english("zones.kindWord.catalog"))))
  assert.deepEqual(kinds, ["catalog"])
  assert.equal(screen.getByText(line).id, group.getAttribute("aria-describedby"))
  await user.click(screen.getByText(String(english("zones.kindWord.stub"))))
  assert.deepEqual(kinds, ["catalog", "stub"])
  assert.equal(screen.queryByText(line), null)
  assert.equal(group.getAttribute("aria-describedby"), null)
})

test("Local root gives its own line, and the choice sends the kind local_root", async () => {
  const user = userEvent.setup()
  kinds.length = 0
  render(<Host />)
  const group = screen.getByRole("radiogroup", { name: String(english("zones.kind")) })
  await user.click(screen.getByText(String(english("zones.kindWord.localRoot"))))
  assert.deepEqual(kinds, ["local_root"])
  const line = screen.getByText(String(english("zones.localRoot.addLine")))
  assert.equal(line.id, group.getAttribute("aria-describedby"))
  assert.equal(screen.queryAllByText(String(english("zones.catalog.addLine"))).length, 0)
})
