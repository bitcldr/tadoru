// The donut of features/overview/donut.tsx, rendered: the legend beside the ring, whose rows open
// the popover of their part. The rules of the open popover and of the part that is lit are pure,
// in features/overview/donuts.ts, with their tests in donuts.test.ts. Each assert compares a text,
// a number or a boolean, never an element.
import assert from "node:assert/strict"

import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Donut } from "@/features/overview/donut"
import { SOURCES_DONUT, sourcesDonut } from "@/features/overview/donuts"
import type { Hour } from "@/lib/api/stats"

import { english } from "../../helpers.ts"

const words = (key: string) => String(english(key))
const TITLE = "How answered"
const RETRY = { onRetry: () => undefined, busy: false }

// One hour with every source, so Cached holds its rows of the kinds of answer.
const HOUR: Hour = {
  hour: 0,
  queries: 90,
  blocked: 5,
  cached: 30,
  failed: 4,
  counting: false,
  behind: false,
  p50_us: 0,
  p95_us: 0,
  p99_us: 0,
  kept: "all",
  stale: 2,
  synthesized: 3,
  authoritative: 10,
  local: 14,
  recursed: 20,
  forwarded: 16,
}

function donut(extra: { note?: string; link?: React.ReactNode } = {}) {
  return render(
    <Donut
      title={TITLE}
      panel={{ data: sourcesDonut([HOUR]), problem: null }}
      {...SOURCES_DONUT}
      retry={RETRY}
      {...extra}
    />,
  )
}

const CACHED = words("overview.series.cached")
// The row of a part in the legend: its button starts with the words of the part.
const row = (label: string) =>
  within(screen.getByRole("list", { name: TITLE }))
    .getAllByRole("button")
    .find((button) => button.textContent?.startsWith(label))
const rowOf = (label: string) => {
  const found = row(label)
  if (found === undefined) throw new Error(`the legend has no row ${label}`)
  return found
}
const popup = () => document.querySelector('[data-slot="popover-content"]')

test("each part has a row of the legend that is a button, and a click opens the popover of its part", async () => {
  const user = userEvent.setup()
  donut()
  const rows = within(screen.getByRole("list", { name: TITLE })).getAllByRole("listitem")
  assert.equal(rows.length, 6)
  for (const item of rows) assert.equal(within(item).getAllByRole("button").length, 1)
  assert.equal(rowOf(CACHED).getAttribute("type"), "button")
  await user.click(rowOf(CACHED))
  const dialog = await screen.findByRole("dialog", { name: CACHED })
  assert.equal(dialog.textContent?.includes(words("overview.parts.cached.meaning")), true)
})

for (const key of ["{Enter}", " "]) {
  test(`${key === " " ? "Space" : "Enter"} opens the popover of a row, and Escape closes it and gives the focus back`, async () => {
    const user = userEvent.setup()
    donut()
    rowOf(CACHED).focus()
    await user.keyboard(key)
    await screen.findByRole("dialog", { name: CACHED })
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(popup() === null, true, "a popover is open"))
    assert.equal(document.activeElement === rowOf(CACHED), true, "the focus is not on the row")
  })
}

test("a pointer that rests on a row lights its part and opens no popover", async () => {
  // Fake timers that move with the clock, so the wait covers any delay of a hover open, and the
  // hover of user-event, which waits on timers of its own, still ends.
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  donut()
  assert.equal(rowOf(CACHED).classList.contains("bg-muted"), false, "the row is lit before the pointer")
  await user.hover(rowOf(CACHED))
  await act(() => vi.advanceTimersByTimeAsync(10_000))
  const lit = rowOf(CACHED).classList.contains("bg-muted")
  const open = popup() !== null
  vi.useRealTimers()
  assert.equal(lit, true, "the row is not lit")
  assert.equal(open, false, "a popover is open")
})

// One width for the popups of help text: the popup of a donut legend is 24rem wide, as the help of
// a field is. The facts and the examples make some popovers tall, such as the one of Written by
// this server on a short phone, so a popover is never taller than the screen and scrolls inside.
test("the popover of a part is 24rem wide, never wider or taller than the screen, and scrolls inside", async () => {
  const user = userEvent.setup()
  donut()
  await user.click(rowOf(CACHED))
  await screen.findByRole("dialog", { name: CACHED })
  for (const name of ["w-96", "max-w-(--available-width)", "max-h-(--available-height)", "overflow-y-auto"]) {
    assert.equal(popup()?.classList.contains(name), true, name)
  }
})

// A fact can define a term that a row of "It holds" uses, such as the time to live of the rows of
// Cached, so the facts come before the rows.
test("the facts of a part come before what it holds", async () => {
  const user = userEvent.setup()
  donut()
  await user.click(rowOf(CACHED))
  const text = (await screen.findByRole("dialog", { name: CACHED })).textContent ?? ""
  const fact = words("overview.parts.cached.fact").split("{{")[0] ?? ""
  const holds = text.indexOf(words("overview.donut.info.holds"))
  const fresh = text.indexOf(words("overview.parts.cachedKinds.fresh"))
  assert.ok(fact.length > 0, "the fact has no text")
  assert.ok(text.indexOf(fact) > 0, "the popover shows no fact")
  assert.ok(holds > text.indexOf(fact), "the rows come before the facts")
  assert.ok(fresh > holds, "the rows do not follow It holds")
})

// The note says more of the parts, such as the failed queries, and the link under it opens them.
test("the note and then the link show under the legend", () => {
  donut({ note: "Some queries failed.", link: <a href="/queries/">Show the failed queries</a> })
  const list = screen.getByRole("list", { name: TITLE })
  const note = screen.getByText("Some queries failed.")
  const link = screen.getByRole("link", { name: "Show the failed queries" })
  assert.equal(Boolean(list.compareDocumentPosition(note) & Node.DOCUMENT_POSITION_FOLLOWING), true)
  assert.equal(Boolean(note.compareDocumentPosition(link) & Node.DOCUMENT_POSITION_FOLLOWING), true)
  assert.equal(note.classList.contains("text-muted-foreground"), true)
})
