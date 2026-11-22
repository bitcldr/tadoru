// DnssecTip of features/cache/dnssec-tip.tsx, rendered alone (ADR-088): a popup of help opens on a
// tap, a click or a key, and never on a pointer that rests on its button (decision 536).
// tests/features/cache/page.test.tsx holds its words and its places on the page. Each assert
// compares a text or a boolean, never an element (06-typescript-style.md, "Tests").
import assert from "node:assert/strict"

import { act, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { DnssecTip } from "@/features/cache/dnssec-tip"

import { english } from "../../helpers.ts"

const words = (key: string) => String(english(key))

// Fake timers that move with the clock, so a hover of user-event ends, and the test moves the
// time past any delay of a hover open (06-typescript-style.md, "Tests").
test("the word DNSSEC opens nothing on a pointer that rests on it", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  render(<DnssecTip />)
  await user.hover(screen.getByRole("button", { name: words("cache.dnssec") }))
  await act(() => vi.advanceTimersByTimeAsync(10_000))
  const open = screen.queryByRole("dialog") !== null
  vi.useRealTimers()
  assert.equal(open, false, "a resting pointer opens the popup")
})

test("the word DNSSEC opens its popup on Enter and on Space", async () => {
  const user = userEvent.setup()
  render(<DnssecTip />)
  for (const key of ["{Enter}", " "]) {
    screen.getByRole("button", { name: words("cache.dnssec") }).focus()
    await user.keyboard(key)
    await screen.findByRole("dialog", { name: words("cache.dnssecTip") })
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the popup stays open"))
  }
})
