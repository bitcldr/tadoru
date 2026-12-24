// The panel "Upstream servers" of the overview, features/overview/upstreams-table.tsx, rendered. The
// rows come from the pure features/overview/upstream-rows.ts, with its tests in
// upstream-rows.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { upstreamsPanel } from "@/features/overview/upstream-rows"
import { UpstreamsTable } from "@/features/overview/upstreams-table"
import type { Attempts, UpstreamRow } from "@/lib/api/stats"
import { formatHour } from "@/lib/format"

import { english } from "../../helpers.ts"

const words = (key: string) => String(english(`overview.upstreams.${key}`))
const MINUTE = 60_000
const NOW = Date.UTC(2026, 11, 24, 15, 0, 30)
const FULL = NOW - 62 * MINUTE

const WALK: Attempts = { since: FULL, asked: 0, answered: 0, failed: 0, dropped: 0 }
const ROW: UpstreamRow = {
  route: "ordinary",
  upstream: "192.0.2.1:853",
  protocol: "tls",
  state: "in-use",
  since: FULL,
  asked: 1812,
  answered: 1805,
  failed: 7,
  dropped: 0,
  p50: { from_us: 13_300, to_us: 17_800 },
  p95: { from_us: 10_000_000 },
}

const RETRY = { onRetry: () => undefined, busy: false }

function show(upstreams: UpstreamRow[], walk?: Attempts) {
  const panel = upstreamsPanel({ data: { window_seconds: 3600, upstreams, walk }, problem: null }, NOW)
  return render(<UpstreamsTable panel={panel} retry={RETRY} />)
}

const heads = () => screen.getAllByRole("columnheader").map((head) => head.textContent)

// The texts of each row, without the labels that only a phone shows.
const cells = () =>
  [...document.querySelectorAll("tbody tr")].map((row) =>
    [...row.children].map((cell) => {
      const copy = cell.cloneNode(true) as HTMLElement
      for (const label of copy.querySelectorAll(".md\\:hidden")) label.remove()
      return copy.textContent
    }),
  )

const BASE = ["server", "transport", "state", "p50", "p95", "asked", "answered", "failed"]

test("a row gives the server, its transport, its state, the edges of its times and its counts", () => {
  show([ROW])
  assert.deepEqual(heads(), BASE.map(words))
  assert.deepEqual(cells(), [["192.0.2.1:853", "DoT", "In use", "<18 ms", "≥10 s", "1,812", "1,805", "7"]])
  assert.equal(screen.queryByText(words("lastHour")) !== null, true)
  assert.equal(screen.queryByText(words("droppedNote")) === null, true)
})

test("an upstream that nobody asked has a dash for its times, and 0 for its counts", () => {
  show([{ ...ROW, ...WALK, p50: null, p95: undefined, state: "resting" }])
  assert.deepEqual(cells()[0]?.slice(2), ["Resting", "–", "–", "0", "0", "0"])
})

test("the walk has a dash for its transport and its state, beside a forward", () => {
  show([{ ...ROW, route: "lab.example." }], WALK)
  assert.deepEqual(heads(), ["server", "names", ...BASE.slice(1)].map(words))
  const [forward, walk] = cells()
  assert.equal(forward?.[1], "lab.example.")
  assert.deepEqual(walk?.slice(0, 4), [words("walk"), words("otherNames"), "–", "–"])
})

test("a dropped attempt brings its column, and the line that says how to read the times", () => {
  show([ROW, { ...ROW, dropped: 40 }])
  assert.deepEqual(heads(), [...BASE, "dropped"].map(words))
  assert.deepEqual(
    cells().map((row) => row.at(-1)),
    ["0", "40"],
  )
  assert.equal(screen.queryByText(words("droppedNote")) !== null, true)
})

test("after a restart, the title row names the start in place of the last hour", () => {
  const since = NOW - 20 * MINUTE
  show([{ ...ROW, since }])
  assert.equal(screen.queryByText(`Since ${formatHour(since)}`) !== null, true)
  assert.equal(screen.queryByText(words("lastHour")) === null, true)
  assert.deepEqual(heads(), BASE.map(words))
})

test("rows that start at different times each name their start", () => {
  const since = NOW - 20 * MINUTE
  show([ROW, { ...ROW, since }])
  assert.deepEqual(heads(), [...BASE, "countsSince"].map(words))
  assert.deepEqual(
    cells().map((row) => row.at(-1)),
    [formatHour(FULL), formatHour(since)],
  )
})

test("where every row starts at a time of its own, the title row names no time", () => {
  show([
    { ...ROW, since: NOW - 20 * MINUTE },
    { ...ROW, since: NOW - 5 * MINUTE },
  ])
  assert.deepEqual(heads(), [...BASE, "countsSince"].map(words))
  assert.equal(screen.queryByText(words("lastHour")) === null, true)
  assert.equal(screen.queryByText(/^Since /) === null, true)
})

// A server with no forwarder asks a second name server where the first is slow, so the walk alone can
// have dropped attempts.
test("the walk alone shows its dropped attempts, with the line for any row", () => {
  show([], { ...WALK, asked: 9, answered: 6, dropped: 3 })
  assert.deepEqual(heads(), ["server", "p50", "p95", "asked", "answered", "failed", "dropped"].map(words))
  assert.equal(cells()[0]?.at(-1), "3")
  assert.equal(screen.queryByText(words("droppedNote")) !== null, true)
})

test("each header of a number opens the tip of its own column", async () => {
  const user = userEvent.setup()
  show([{ ...ROW, dropped: 1 }])
  for (const name of ["p50", "p95", "asked", "answered", "failed", "dropped"]) {
    const head = screen.getByRole("columnheader", { name: words(name) })
    await user.click(within(head).getByRole("button"))
    const tip = await screen.findByRole("dialog", { name: words(name) })
    assert.equal(tip.textContent, words(`${name}Info`), name)
    await user.keyboard("{Escape}")
    // The label of a phone opens the same tip in the row.
    const row = screen.getAllByRole("row")[1]
    assert.ok(row)
    await user.click(within(row).getByRole("button", { name: words(name) }))
    await waitFor(() => assert.equal(screen.getByRole("dialog").textContent, words(`${name}Info`), name))
    await user.keyboard("{Escape}")
    await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  }
})

test("the walk opens its tip", async () => {
  const user = userEvent.setup()
  show([], WALK)
  await user.click(screen.getByRole("button", { name: words("walk") }))
  assert.equal((await screen.findByRole("dialog", { name: words("walk") })).textContent, words("walkInfo"))
})

test("the state of a resting upstream opens its tip, which says why Failed can stay at 0", async () => {
  const user = userEvent.setup()
  show([{ ...ROW, state: "resting" }])
  const state = within(screen.getByRole("table")).getByRole("button", { name: words("resting") })
  assert.equal(state.classList.contains("text-ochre"), true)
  await user.click(state)
  const tip = await screen.findByRole("dialog", { name: words("resting") })
  assert.equal(tip.textContent, words("restingInfo"))
})

test("a server that asks no other says so, and names no time", () => {
  show([])
  assert.equal(screen.queryByText(words("none")) !== null, true)
  assert.equal(screen.queryByRole("table") === null, true)
  assert.equal(screen.queryByText(words("lastHour")) === null, true)
})

test("the panel shows gray bars before the first read, and the problem of a failed one with Try again", async () => {
  const user = userEvent.setup()
  let retries = 0
  const retry = { onRetry: () => (retries += 1), busy: false }
  const { rerender } = render(<UpstreamsTable panel={{ data: null, problem: null }} retry={retry} />)
  assert.equal(screen.queryByText(String(english("feedback.loading"))) !== null, true)
  const problem = { type: "/problems/busy", title: "Another request of this kind is running", status: 429 }
  rerender(<UpstreamsTable panel={{ data: null, problem }} retry={retry} />)
  assert.match(screen.getByRole("alert").textContent ?? "", /Another request of this kind is running/)
  await user.click(screen.getByRole("button", { name: String(english("feedback.tryAgain")) }))
  assert.equal(retries, 1)
})
