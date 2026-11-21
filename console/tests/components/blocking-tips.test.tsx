// The tooltips of the top bar of components/shell/blocking-switch.tsx and node-name.tsx,
// rendered (AL-A-001 of task 14 of docs/07-parity/07-audit-fixes.md). Each trigger is a button
// that the keyboard reaches. Enter or Space on it is a click, and the click keeps its tooltip
// open, so a keyboard user who presses the button still reads the problem. The state of blocking
// is a stand-in of useBlocking, and the name of the node a stand-in of useNodeName.
import assert from "node:assert/strict"

import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { BlockingSwitch } from "@/components/shell/blocking-switch"
import { NodeName } from "@/components/shell/node-name"
import { TooltipProvider } from "@/components/ui/tooltip"
import type { Problem } from "@/lib/api/problem"

const PROBLEM: Problem = { type: "about:blank", title: "The server is starting", status: 503 }

vi.mock("@/contexts/blocking", () => ({
  useBlocking: () => ({
    current: { kind: "on" },
    problem: PROBLEM,
    answeredAt: 0,
    readNow: () => undefined,
    change: () => Promise.resolve({ ok: true }),
  }),
}))
vi.mock("@/contexts/session", () => ({ useSession: () => ({ identity: { name: "ada", role: "viewer" } }) }))
vi.mock("@/hooks/use-node-name", () => ({ useNodeName: () => "dns1" }))

// The text of the open tooltip, or null while none is open.
const tipText = () => document.querySelector('[data-slot="tooltip-content"]')?.textContent ?? null

// Tab from the start of the page until the focus is on the button.
async function tabTo(user: ReturnType<typeof userEvent.setup>, button: HTMLElement) {
  for (let step = 0; step < 20 && document.activeElement !== button; step++) await user.tab()
  assert.ok(document.activeElement === button, "Tab never reached the trigger")
}

for (const key of ["{Enter}", " "]) {
  test(`the stale mark keeps its tooltip open after ${key === " " ? "Space" : "Enter"}`, async () => {
    const user = userEvent.setup()
    render(
      <TooltipProvider>
        <BlockingSwitch />
      </TooltipProvider>,
    )
    const mark = await screen.findByRole("button", { name: "The last read of the state failed, so it can be old." })
    await tabTo(user, mark)
    await waitFor(() => assert.match(tipText() ?? "", /The last read of the state failed/))
    await user.keyboard(key)
    assert.equal(mark.hasAttribute("data-popup-open"), true, "the click closed the tooltip")
    assert.match(tipText() ?? "", /The last read of the state failed/)
  })
}

test("the name of the node keeps its tooltip open after Enter", async () => {
  const user = userEvent.setup()
  render(
    <TooltipProvider>
      <NodeName />
    </TooltipProvider>,
  )
  const name = await screen.findByRole("button", { name: "Node dns1" })
  await tabTo(user, name)
  await waitFor(() => assert.equal(tipText(), "Node dns1"))
  await user.keyboard("{Enter}")
  assert.equal(name.hasAttribute("data-popup-open"), true, "the click closed the tooltip")
  assert.equal(tipText(), "Node dns1")
})
