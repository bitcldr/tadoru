// HelpTip of components/forms/help-tip.tsx, rendered: the info button beside a label that opens the
// whole help of a field (03-design-system.md, "Layout" and "Words", decision 318). The width of the
// screen is a stand-in of useIsMobile. Each assert compares a text or a boolean, never an element.
import assert from "node:assert/strict"

import { act, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { HelpTip } from "@/components/forms/help-tip"

const screenSize = vi.hoisted(() => ({ phone: false }))
vi.mock("@/hooks/use-mobile", () => ({ useIsMobile: () => screenSize.phone }))

beforeEach(() => {
  screenSize.phone = false
})

const HELP = "The address of the server, such as tls://dns.example:853."
const tip = () => render(<HelpTip label="Server" help={HELP} about="About Server" />)
const button = () => screen.getByRole("button", { name: "About Server" })
const popup = () => document.querySelector('[data-slot="popover-content"]')

test("the button takes its name from the page, and a pointer that rests on it opens nothing", async () => {
  // Fake timers, so the wait covers any delay of a hover open, with no wait on the real clock.
  // A hover of user-event waits on timers of its own. With fake timers that do not move with the
  // clock it never ends, so the fake timers also move with the clock (shouldAdvanceTime).
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  tip()
  await user.hover(button())
  await act(() => vi.advanceTimersByTimeAsync(10_000))
  const open = popup() !== null
  vi.useRealTimers()
  assert.equal(open, false, "a popup is open")
})

test("a click opens the help in a popup named by the label and described by the help", async () => {
  const user = userEvent.setup()
  tip()
  await user.click(button())
  const dialog = await screen.findByRole("dialog", { name: "Server" })
  assert.equal(dialog.textContent, `Server${HELP}`)
  assert.equal(screen.getByText(HELP).id, dialog.getAttribute("aria-describedby"))
})

for (const key of ["{Enter}", " "]) {
  test(`${key === " " ? "Space" : "Enter"} opens the help, and Escape closes it and gives the focus back`, async () => {
    const user = userEvent.setup()
    tip()
    await user.tab()
    assert.equal(document.activeElement === button(), true, "Tab did not reach the button")
    await user.keyboard(key)
    await screen.findByRole("dialog", { name: "Server" })
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(popup() === null, true, "a popup is open"))
    assert.equal(document.activeElement === button(), true, "the focus is not on the button")
  })
}

// One width for the popups of help text: the help of a field and the popup of a donut legend are
// 24rem wide, and never wider than the screen. A help taller than the room scrolls inside.
test("the popup is 24rem wide, never wider or taller than the screen, and scrolls inside", async () => {
  const user = userEvent.setup()
  tip()
  await user.click(button())
  await screen.findByRole("dialog", { name: "Server" })
  for (const name of ["w-96", "max-w-(--available-width)", "max-h-(--available-height)", "overflow-y-auto"]) {
    assert.equal(popup()?.classList.contains(name), true, name)
  }
})

// On a phone, the popup opens above the button, so it does not cover the input under the label.
for (const [phone, side] of [
  [true, "top"],
  [false, "bottom"],
] as const) {
  test(`${phone ? "on a phone" : "on a wide screen"} the popup opens on the side ${side}`, async () => {
    screenSize.phone = phone
    const user = userEvent.setup()
    tip()
    await user.click(button())
    await screen.findByRole("dialog", { name: "Server" })
    await waitFor(() => assert.equal(popup()?.getAttribute("data-side"), side))
  })
}
