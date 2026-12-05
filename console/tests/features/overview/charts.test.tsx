// The two charts of the overview, rendered: "Queries per hour, by answer" of
// features/overview/queries-chart.tsx and "Active devices per hour" of
// features/overview/devices-chart.tsx. The points, the ticks and the summaries come from the pure
// series.ts and device-series.ts, with their tests. happy-dom has no layout, so each box measures
// 800 by 160 px, and Recharts draws its svg. Each assert compares a text, a number or a boolean,
// never an element.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { DevicesChart } from "@/features/overview/devices-chart"
import { deviceSeries, devicesSummary } from "@/features/overview/device-series"
import { QueriesChart } from "@/features/overview/queries-chart"
import { axisTicks, type ChartBehind, hourlySeries, queriesSummary, Y_AXIS_WIDTH } from "@/features/overview/series"
import type { Hour } from "@/lib/api/stats"
import i18n from "@/i18n"
import { formatHour, formatHourOfDate } from "@/lib/format"

import { english } from "../../helpers.ts"

const words = (key: string, values: Record<string, unknown> = {}) =>
  String(english(key)).replace(/\{\{(\w+)[^}]*\}\}/g, (_, name: string) => String(values[name]))
const RETRY = { onRetry: () => undefined, busy: false }
const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)
const END = START + 23 * HOUR_MS
const at = (index: number) => START + index * HOUR_MS

// The box of each chart measures 800 by 160 px. Every other box, such as the span in which
// Recharts measures the text of a tick, measures 0, as in happy-dom. Recharts reads the size of the
// box through clientWidth and clientHeight, and other parts of it through getBoundingClientRect, so
// the three give the same size.
const WIDTH = 800
const HEIGHT = 160
const chartBox = (element: Element) => element.classList.contains("recharts-responsive-container")
const original = HTMLElement.prototype.getBoundingClientRect
const clientSize = (name: "clientWidth" | "clientHeight", size: number) => {
  const get = Object.getOwnPropertyDescriptor(Element.prototype, name)?.get
  vi.spyOn(HTMLElement.prototype, name, "get").mockImplementation(function (this: HTMLElement) {
    return chartBox(this) ? size : (get?.call(this) ?? 0)
  })
}
beforeEach(() => {
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (this: HTMLElement) {
    if (!chartBox(this)) return original.call(this)
    return {
      width: WIDTH,
      height: HEIGHT,
      top: 0,
      left: 0,
      right: WIDTH,
      bottom: HEIGHT,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    }
  })
  clientSize("clientWidth", WIDTH)
  clientSize("clientHeight", HEIGHT)
})

function hour(index: number, counts: Partial<Hour>): Hour {
  return {
    hour: at(index),
    queries: 0,
    blocked: 0,
    cached: 0,
    failed: 0,
    counting: false,
    behind: false,
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
    kept: "all",
    ...counts,
  }
}

// Hours 0, 2 and 3 count their devices. Hour 1 has queries and no count, so it was not counted.
const HOURS = [
  hour(0, { queries: 30, cached: 10, devices: 2 }),
  hour(1, { queries: 12, blocked: 2 }),
  hour(2, { queries: 40, failed: 1, devices: 3 }),
  hour(3, { queries: 8, devices: 4 }),
]

const devicesChart = (hours: Hour[] = HOURS) =>
  render(<DevicesChart panel={{ data: deviceSeries(hours, START, END), problem: null }} range="24h" retry={RETRY} />)
const queriesChart = (behind: ChartBehind | null = null, hours: Hour[] = HOURS) =>
  render(
    <QueriesChart
      panel={{ data: hourlySeries(hours, START, END), problem: null }}
      range="24h"
      behind={behind}
      retry={RETRY}
    />,
  )

// The panel of a chart, found by its title.
const panel = (title: string) => {
  const section = screen.getByRole("heading", { name: title }).closest("section")
  if (section === null) throw new Error(`the panel ${title} is no section`)
  return section
}
const DEVICES = words("overview.devices")
const QUERIES = words("overview.chart.title")
const surface = (section: HTMLElement) => section.querySelector("svg.recharts-surface")
const tip = (section: HTMLElement) => section.querySelector(".recharts-tooltip-wrapper")?.textContent ?? ""
const fills = (section: HTMLElement, selector: string) =>
  [...section.querySelectorAll(selector)].map((shape) => shape.getAttribute("fill"))

// The chart has the title of its panel as its name, and a line for a screen reader sums it up.
test("the chart of devices is named by its panel, and a line for a screen reader sums it up", () => {
  devicesChart()
  const section = panel(DEVICES)
  assert.equal(surface(section)?.querySelector("title")?.textContent, DEVICES)
  const summary = devicesSummary(deviceSeries(HOURS, START, END), "24h")
    .map((phrase) => i18n.t(phrase.key, phrase.values))
    .join(" ")
  const line = section.querySelector("p.sr-only")
  assert.equal(line?.textContent, summary)
})

test("the chart of queries is named by its panel, and a line for a screen reader sums it up", () => {
  queriesChart()
  const section = panel(QUERIES)
  assert.equal(surface(section)?.querySelector("title")?.textContent, QUERIES)
  const summary = queriesSummary(hourlySeries(HOURS, START, END), "24h")
    .map((phrase) => i18n.t(phrase.key, phrase.values))
    .join(" ")
  assert.equal(section.querySelector("p.sr-only")?.textContent, summary)
})

// The bars of devices have their own color, and a faint band marks each run of hours that were not
// counted, so an hour that is not known looks different from an hour with no device. The legend
// beside the title names both.
test("the chart of devices has its color, a band for the hours that were not counted, and a legend of both", () => {
  devicesChart()
  const section = panel(DEVICES)
  assert.deepEqual(fills(section, ".recharts-bar-rectangle path"), Array(3).fill("var(--series-devices)"))
  assert.deepEqual(fills(section, ".recharts-reference-area path"), ["var(--muted)"])
  const legend = [...(within(section).getByRole("heading").nextElementSibling?.querySelectorAll("li") ?? [])]
  assert.deepEqual(
    legend.map((item) => item.textContent),
    [words("overview.devicesCount"), words("overview.devicesUnknown")],
  )
  assert.equal(legend[0]?.querySelector("span")?.classList.contains("bg-series-devices"), true)
  assert.equal(legend[1]?.querySelector("span")?.classList.contains("bg-muted"), true)
})

test("where each hour was counted, the chart of devices has no band and its legend no line of them", () => {
  devicesChart([hour(0, { queries: 30, devices: 2 })])
  const section = panel(DEVICES)
  assert.equal(section.querySelectorAll(".recharts-reference-area").length, 0)
  assert.equal(within(section).queryByText(words("overview.devicesUnknown")) === null, true)
})

// Recharts drops an entry with a null value by default, and then hides the tip. The tip takes its
// point from the label of the hour, so an hour that was not counted has its tip too. The keys
// move the tip from hour to hour, as a pointer does.
test("the tip of an hour that was not counted says Not counted, and the next hour gives its devices", async () => {
  const user = userEvent.setup()
  devicesChart()
  const section = panel(DEVICES)
  const chart = surface(section)
  if (!(chart instanceof SVGElement)) throw new Error("the chart draws no svg")
  chart.focus()
  await user.keyboard("{ArrowRight}")
  assert.equal(
    tip(section),
    `${formatHourOfDate(at(1))}${words("overview.devicesCount")}${words("overview.devicesUnknown")}`,
  )
  await user.keyboard("{ArrowRight}")
  assert.equal(tip(section), `${formatHourOfDate(at(2))}${words("overview.devicesCount")}3`)
})

// Both charts take one time axis and one width of the axis of counts, so their hours line up: the
// bar of the devices of an hour starts where the bars of the queries of that hour start.
test("both charts mark the same hours, and the bars of an hour line up", () => {
  devicesChart()
  queriesChart()
  const ticks = (title: string) =>
    [...panel(title).querySelectorAll(".recharts-xAxis-tick-labels tspan")].map((label) => label.textContent)
  const marks = axisTicks(deviceSeries(HOURS, START, END), "24h").map((time) => formatHour(time))
  assert.equal(marks.length, 8)
  assert.deepEqual(ticks(DEVICES), marks)
  assert.deepEqual(ticks(QUERIES), marks)
  const start = (title: string) =>
    panel(title).querySelector(".recharts-cartesian-grid-horizontal line")?.getAttribute("x1")
  assert.equal(start(DEVICES), String(Y_AXIS_WIDTH))
  assert.equal(start(QUERIES), String(Y_AXIS_WIDTH))
  const lefts = (title: string) =>
    new Set([...panel(title).querySelectorAll(".recharts-bar-rectangle path")].map((bar) => bar.getAttribute("x")))
  const queries = lefts(QUERIES)
  assert.equal(lefts(DEVICES).size, 3)
  for (const left of lefts(DEVICES)) assert.equal(queries.has(left), true, `no bar of queries starts at ${left}`)
})

// The note sits under the state of the panel, so it shows under the bars and under the line of an
// empty range, once the hours are read. The time of the hour does not wrap.
const notes = () =>
  [...panel(QUERIES).querySelectorAll("section > p.text-muted-foreground")].map((note) => note.textContent)

test("the chart of queries notes the hour from which its counts can be behind, under the bars", () => {
  queriesChart({ kind: "from", hour: at(2) })
  const time = formatHour(at(2))
  assert.deepEqual(notes(), [words("overview.chart.behind", { time }).replace(/<\/?time>/g, "")])
  const whole = within(panel(QUERIES)).getByText(time)
  assert.equal(whole.tagName, "SPAN")
  assert.equal(whole.classList.contains("whitespace-nowrap"), true)
  const bars = panel(QUERIES).querySelector(".recharts-responsive-container")
  const note = panel(QUERIES).lastElementChild
  assert.equal(Boolean(bars && note && bars.compareDocumentPosition(note) & Node.DOCUMENT_POSITION_FOLLOWING), true)
})

test("the chart of queries notes the newest hours where no hour names when its counts are behind", () => {
  queriesChart({ kind: "newest" })
  assert.deepEqual(notes(), [words("overview.chart.behindNewest")])
})

test("the chart of queries notes the counts that can be behind also in an empty range", () => {
  queriesChart({ kind: "newest" }, [])
  assert.deepEqual(notes(), [words("overview.noQueries"), words("overview.chart.behindNewest")])
})

test("the chart of queries has no note where its counts are not behind, or before the first read", () => {
  queriesChart(null)
  assert.deepEqual(notes(), [])
  render(<QueriesChart panel={{ data: null, problem: null }} range="24h" behind={{ kind: "newest" }} retry={RETRY} />)
  const sections = [...document.querySelectorAll("section")]
  assert.equal(sections.length, 2)
  assert.equal(sections[1]?.textContent?.includes(words("overview.chart.behindNewest")), false)
})

// An hour that rests on kept rows alone gives a third gray line in its tip, and the chart gives a
// gray line under it, after the note of the hours that were not counted. The bars keep their color.
const SAMPLED = [
  hour(0, { queries: 12, kept: "counts_alone" }),
  hour(1, { queries: 30, devices: 2, kept: "one_in", one_in: 10 }),
  hour(2, { queries: 40, devices: 3 }),
]
const lines = () =>
  [...panel(DEVICES).querySelectorAll("section > p.text-muted-foreground")].map((note) => note.textContent)

test("the chart of devices gives the note of the sample after the note of the hours not counted", () => {
  devicesChart(SAMPLED)
  assert.deepEqual(lines(), [words("overview.devicesNote"), words("overview.sample.devices")])
})

test("the chart of devices has no note of a sample where every hour keeps every query", () => {
  devicesChart()
  assert.deepEqual(lines(), [words("overview.devicesNote")])
})

test("the tip of a sampled hour says Kept rows only, and the tip of another hour does not", async () => {
  const user = userEvent.setup()
  devicesChart(SAMPLED)
  const section = panel(DEVICES)
  const chart = surface(section)
  if (!(chart instanceof SVGElement)) throw new Error("the chart draws no svg")
  chart.focus()
  await user.keyboard("{ArrowRight}")
  assert.equal(
    tip(section),
    `${formatHourOfDate(at(1))}${words("overview.devicesCount")}2${words("overview.sample.devicesTip")}`,
  )
  await user.keyboard("{ArrowRight}")
  assert.equal(tip(section), `${formatHourOfDate(at(2))}${words("overview.devicesCount")}3`)
})

test("the bars of sampled hours keep the color of the bars of the devices", () => {
  devicesChart(SAMPLED)
  const fills = [...panel(DEVICES).querySelectorAll(".recharts-bar-rectangle path")].map((bar) =>
    bar.getAttribute("fill"),
  )
  assert.ok(fills.length > 0)
  assert.deepEqual(new Set(fills), new Set(["var(--series-devices)"]))
})
