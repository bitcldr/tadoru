// The panel of a stub zone, StubPanel of features/zones/stub/stub-panel.tsx. The two settings of the
// zone file show with a line that says they are settings, and a check that is off shows in ochre.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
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

test("a learned stub shows its last try with the words of the server, and a try that runs", () => {
  render(
    <StubPanel
      panel={stubPanel({
        source: "learned",
        servers: [],
        dnssec: "validate",
        rebind_protection: true,
        last_try: { at: 1_795_680_000, outcome: "failed", detail: "10.0.0.53 refused the question" },
        running: true,
      } as StubRow)}
    />,
  )
  const tried = row("zones.stub.lastTry")
  assert.ok(tried.textContent?.includes(words("zones.stub.tryOf.failed")))
  assert.ok(tried.textContent?.includes("10.0.0.53 refused the question"))
  assert.equal(row("zones.stub.running").textContent, words("zones.stub.runningNow"))
  // No control was given, so no button shows.
  assert.equal(screen.queryByRole("button", { name: words("zones.stub.refreshNow.action") }) === null, true)
})

test("Refresh now asks, is off while an ask is in flight, and shows the line of the answer in its color", async () => {
  const asks: number[] = []
  const panel = stubPanel({ source: "learned", servers: [], dnssec: "validate", rebind_protection: true } as StubRow)
  const line = { tone: "ochre", phrase: { key: "zones.stub.refreshNow.busy", values: {} } } as const
  const { rerender } = render(
    <StubPanel panel={panel} refresh={{ asking: false, line: null, onAsk: () => asks.push(1) }} />,
  )
  await userEvent.setup().click(screen.getByRole("button", { name: words("zones.stub.refreshNow.action") }))
  assert.equal(asks.length, 1)
  rerender(<StubPanel panel={panel} refresh={{ asking: true, line: null, onAsk: () => asks.push(1) }} />)
  assert.equal(
    (screen.getByRole("button", { name: words("zones.stub.refreshNow.action") }) as HTMLButtonElement).disabled,
    true,
  )
  rerender(<StubPanel panel={panel} refresh={{ asking: false, line, onAsk: () => asks.push(1) }} />)
  const shown = screen.getByText(words("zones.stub.refreshNow.busy"))
  assert.ok(shown.classList.contains("text-ochre"))
  assert.equal(row("zones.stub.lastTry").textContent, words("zones.stub.lastTryNotYet"))
})
