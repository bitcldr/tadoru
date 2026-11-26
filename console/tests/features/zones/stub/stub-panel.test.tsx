// The panel of a stub zone, StubPanel of features/zones/stub/stub-panel.tsx. The two settings of the
// zone file show with a line that says they are settings, and a check that is off shows in ochre.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import { test } from "vitest"

import type { StubRow } from "../../../../lib/api/zones.ts"
import { StubPanel } from "@/features/zones/stub/stub-panel"
import { stubPanel } from "@/features/zones/stub/stub"

import { english } from "../../../helpers.ts"

const words = (key: string) => String(english(key))

function show(parts: Partial<StubRow>) {
  const row = { source: "static", servers: [], dnssec: "validate", rebind_protection: true, ...parts } as StubRow
  render(<StubPanel panel={stubPanel(row)} />)
}

test("the defaults show Validate and On, with the default and the limit in words", () => {
  show({})
  const dnssec = screen.getByText(words("zones.stub.dnssecOf.validate"))
  const rebind = screen.getByText(words("zones.stub.rebindOf.on"))
  assert.equal(dnssec.classList.contains("text-ochre"), false)
  assert.equal(rebind.classList.contains("text-ochre"), false)
  assert.ok(screen.getByText(words("zones.stub.dnssec")))
  assert.ok(screen.getByText(words("zones.stub.rebind")))
  assert.ok(screen.getByText(words("zones.stub.dnssecHelp")))
  assert.ok(screen.getByText(words("zones.stub.rebindHelp")))
})

test("an insecure stub with the rebinding check off shows both in ochre", () => {
  show({ dnssec: "insecure", rebind_protection: false })
  assert.ok(screen.getByText(words("zones.stub.dnssecOf.insecure")).className.includes("ochre"))
  assert.ok(screen.getByText(words("zones.stub.rebindOf.off")).className.includes("ochre"))
})
