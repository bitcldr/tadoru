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

// The dd that follows the dt with this label: the value and the help line of one row.
function row(label: string) {
  const dd = screen.getByText(words(label)).closest("dt")?.nextElementSibling
  assert.ok(dd, label)
  return dd
}

const valueOf = (dd: Element) => dd.querySelector("span")
const helpOf = (dd: Element) => dd.querySelector("p")

test("the defaults show Validate and On, each with the help line of its own row", () => {
  show({})
  const dnssec = row("zones.stub.dnssec")
  const rebind = row("zones.stub.rebind")
  assert.equal(valueOf(dnssec)?.textContent, words("zones.stub.dnssecOf.validate"))
  assert.equal(valueOf(rebind)?.textContent, words("zones.stub.rebindOf.on"))
  assert.equal(valueOf(dnssec)?.classList.contains("text-ochre"), false)
  assert.equal(valueOf(rebind)?.classList.contains("text-ochre"), false)
  assert.equal(helpOf(dnssec)?.textContent, words("zones.stub.dnssecHelp"))
  assert.equal(helpOf(rebind)?.textContent, words("zones.stub.rebindHelp"))
})

test("an insecure stub with the rebinding check off shows both in ochre", () => {
  show({ dnssec: "insecure", rebind_protection: false })
  const dnssec = row("zones.stub.dnssec")
  const rebind = row("zones.stub.rebind")
  assert.equal(valueOf(dnssec)?.textContent, words("zones.stub.dnssecOf.insecure"))
  assert.equal(valueOf(rebind)?.textContent, words("zones.stub.rebindOf.off"))
  assert.ok(valueOf(dnssec)?.classList.contains("text-ochre"))
  assert.ok(valueOf(rebind)?.classList.contains("text-ochre"))
  assert.equal(helpOf(dnssec)?.textContent, words("zones.stub.dnssecHelp"))
  assert.equal(helpOf(rebind)?.textContent, words("zones.stub.rebindHelp"))
})

test("a dnssec value that the console does not know shows as it comes, in ochre", () => {
  show({ dnssec: "strict" as StubRow["dnssec"] })
  const value = valueOf(row("zones.stub.dnssec"))
  assert.equal(value?.textContent, "strict")
  assert.ok(value?.classList.contains("text-ochre"))
})
