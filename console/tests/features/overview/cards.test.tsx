// The three cards of the overview, features/overview/cards.tsx, rendered: Query activity, Response
// time and Blocklists. The figures come from the pure features/overview/card-data.ts, with its
// tests in card-data.test.ts. The links are plain anchors. Each assert compares a text, a number
// or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { Cards } from "@/features/overview/cards"
import type { LatencyCard } from "@/features/overview/card-data"
import type { Hour } from "@/lib/api/stats"
import { formatHour } from "@/lib/format"
import type { Panel } from "@/lib/polling/panel"

import { english } from "../../helpers.ts"

vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))

const words = (key: string, values: Record<string, unknown> = {}) =>
  String(english(key)).replace(/\{\{(\w+)[^}]*\}\}/g, (_, name: string) => String(values[name]))
const RETRY = { onRetry: () => undefined, busy: false }
const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)

const HOUR: Hour = {
  hour: START,
  queries: 200,
  blocked: 50,
  cached: 80,
  failed: 0,
  counting: false,
  behind: false,
  p50_us: 0,
  p95_us: 0,
  p99_us: 0,
  kept: "all",
}

const BANDS = {
  p50: { from_us: 500, to_us: 1000 },
  p95: { from_us: 10_000, to_us: 20_000 },
  p99: { from_us: 20_000, to_us: 50_000 },
}
const FIGURES: LatencyCard = { kind: "figures", ...BANDS, note: null, behind: false }

function cards(latency: LatencyCard = FIGURES) {
  const ready = <T,>(data: T): Panel<T> => ({ data, problem: null })
  return render(<Cards hours={ready([HOUR])} latency={ready(latency)} rules={ready(1200)} range="24h" retry={RETRY} />)
}

// The section of a card, found by its title.
const card = (key: string) => {
  const section = screen.getByRole("heading", { name: words(key) }).closest("section")
  if (section === null) throw new Error(`the card ${key} is no section`)
  return section
}
// The texts of the notes of Response time: each gray paragraph under its figures, in order.
const notes = () =>
  [...card("overview.cards.responseTime").querySelectorAll("p.text-muted-foreground")]
    .map((note) => note.textContent)
    .filter((text) => text !== words("overview.cards.last.24h"))

// The title of a card of numbers is a heading at 600, which the scan of the headings holds. The
// label of each number is small gray text at 400, not a heading.
test("the label of each number of a card is small gray text at 400", () => {
  cards()
  const labels = [...document.querySelectorAll("dt")]
  assert.deepEqual(
    labels.map((label) => label.textContent),
    ["Queries", "Blocked", "Answered from cache", "p50", "p95", "p99", "Rules on lists"],
  )
  for (const label of labels) {
    assert.equal(label.classList.contains("text-muted-foreground"), true, `${label.textContent} is not gray`)
    assert.equal(label.classList.contains("text-sm"), true, `${label.textContent} is not small`)
    for (const weight of ["font-medium", "font-semibold", "font-bold"])
      assert.equal(label.className.includes(weight), false, `${label.textContent} has ${weight}`)
  }
})

test("Query activity gives the share of the blocked queries under their count", () => {
  cards()
  const values = [...card("overview.cards.activity").querySelectorAll("dd")].map((value) => value.textContent)
  assert.deepEqual(values, ["200", "50", words("overview.cards.share", { share: "25.0%" }), "40.0%"])
})

// The counts and the times are of the range, so their cards name it beside their titles, away
// from the figures. A screen reader that reads the list of figures hears the range as its
// description. Blocklists shows a current count, which no range changes, so it names none.
for (const key of ["overview.cards.activity", "overview.cards.responseTime"]) {
  test(`${words(key)} names the range beside its title, as the description of its figures`, () => {
    cards()
    const section = card(key)
    const title = within(section).getByRole("heading")
    const range = within(section).getByText(words("overview.cards.last.24h"))
    assert.equal(title.parentElement === range.parentElement, true, "the range is not in the row of the title")
    const figures = section.querySelector("dl")
    assert.equal(figures?.getAttribute("aria-describedby"), range.id)
    assert.ok(range.id.length > 0, "the range has no id")
  })
}

test("Blocklists names no range", () => {
  cards()
  const section = card("overview.cards.blocklists")
  assert.equal(within(section).queryByText(/^Last /) === null, true, "Blocklists names a range")
  assert.equal(section.querySelector("dl")?.hasAttribute("aria-describedby"), false)
})

// The three percentiles are of the whole range, as the other cards are, so the card names no
// single hour.
test("Response time gives the three percentiles with their help, and names no hour", async () => {
  const user = userEvent.setup()
  cards()
  const section = card("overview.cards.responseTime")
  const values = [...section.querySelectorAll("dd")].map((value) => value.textContent)
  assert.deepEqual(values, ["<1.0 ms", "<20 ms", "<50 ms"])
  // No line names the slowest hour or a time of day: the chart shows each hour.
  assert.doesNotMatch(section.textContent ?? "", /slowest|\d{2}:\d{2}/i)
  for (const name of ["p50", "p95", "p99"]) {
    await user.click(within(section).getByRole("button", { name }))
    const tip = await screen.findByRole("dialog", { name })
    assert.equal(tip.textContent, words(`overview.cards.${name}Info`))
    await user.keyboard("{Escape}")
  }
})

// The note of the first hour with times wraps on a narrow card. Its time stays whole, so a date
// such as 2026-11-04 and its hour never break at the hyphen or the space.
test("the time of the first hour with times stays whole where its note wraps", () => {
  cards({ ...FIGURES, note: { kind: "since", hour: START + 6 * HOUR_MS } })
  const time = formatHour(START + 6 * HOUR_MS)
  assert.deepEqual(notes(), [words("overview.cards.latencySince", { time }).replace(/<\/?time>/g, "")])
  const whole = within(card("overview.cards.responseTime")).getByText(time)
  assert.equal(whole.tagName, "SPAN")
  assert.equal(whole.classList.contains("whitespace-nowrap"), true)
})

// The note of an hour that is behind shows only where the card says so, under the figures, after
// the other notes. The empty card and the card with no times show it under their line.
const BEHIND: [string, LatencyCard, string[]][] = [
  ["figures", FIGURES, []],
  ["figures that are behind", { ...FIGURES, behind: true }, [words("overview.cards.latencyBehind")]],
  [
    "figures of some hours that are behind",
    { ...FIGURES, note: { kind: "some" }, behind: true },
    [words("overview.cards.latencySome"), words("overview.cards.latencyBehind")],
  ],
  ["an empty range", { kind: "empty", behind: false }, [words("overview.noQueries")]],
  [
    "an empty range that is behind",
    { kind: "empty", behind: true },
    [words("overview.noQueries"), words("overview.cards.latencyBehind")],
  ],
  [
    "a range with no times that is behind",
    { kind: "none", behind: true },
    [words("overview.cards.latencyNone"), words("overview.cards.latencyBehind")],
  ],
]

for (const [name, latency, expected] of BEHIND) {
  test(`Response time shows its notes in order, for ${name}`, () => {
    cards(latency)
    assert.deepEqual(notes(), expected)
  })
}

// Side by side, the cards share the rows of the title, the labels, the figures, the notes and the
// link, so the figures of all three share a line.
test("the three cards share the five rows of the grid", () => {
  cards()
  const sections = [...document.querySelectorAll("section")]
  assert.equal(sections.length, 3)
  const grid = sections[0]?.parentElement
  assert.equal(grid?.classList.contains("xl:grid-rows-[auto_auto_auto_1fr_auto]"), true)
  for (const section of sections) {
    assert.equal(section.parentElement === grid, true, "a card is outside the grid")
    for (const name of ["xl:row-span-5", "xl:grid", "xl:grid-rows-subgrid"])
      assert.equal(section.classList.contains(name), true, name)
  }
})
