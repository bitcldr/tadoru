import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { rangeOf } from "../../../lib/polling/overview-range.ts"
import {
  axisTicks,
  behindFrom,
  chartBehind,
  hasQueries,
  hourlySeries,
  queriesSummary,
  SERIES,
} from "../../../features/overview/series.ts"
import { english, withZone } from "../../helpers.ts"

const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)

function hour(at: number, counts: Partial<Hour>): Hour {
  return {
    hour: at,
    queries: 0,
    blocked: 0,
    cached: 0,
    failed: 0,
    counting: false,
    behind: false,
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
    ...counts,
  }
}

test("the series has one point per hour from `from` to `to`", () => {
  const points = hourlySeries([], START, START + 3 * HOUR_MS + 1234)
  assert.deepEqual(
    points.map((point) => point.hour),
    [START, START + HOUR_MS, START + 2 * HOUR_MS, START + 3 * HOUR_MS],
  )
})

test("an hour without a bucket gives zeros", () => {
  const hours = [hour(START + HOUR_MS, { queries: 100, cached: 40, blocked: 10, failed: 5 })]
  const points = hourlySeries(hours, START, START + 2 * HOUR_MS)
  assert.deepEqual(points, [
    { hour: START, queries: 0, cached: 0, answered: 0, blocked: 0, failed: 0 },
    { hour: START + HOUR_MS, queries: 100, cached: 40, answered: 45, blocked: 10, failed: 5 },
    { hour: START + 2 * HOUR_MS, queries: 0, cached: 0, answered: 0, blocked: 0, failed: 0 },
  ])
})

test("answered is never below 0, and the point keeps the queries of the server", () => {
  // A cached failure counts in two parts, so the four parts can sum past the
  // queries. The tip of the bar gives the queries of the server, as the cards do.
  const hours = [hour(START, { queries: 10, cached: 6, blocked: 2, failed: 4 })]
  const [point] = hourlySeries(hours, START, START)
  assert.deepEqual(point, { hour: START, queries: 10, cached: 6, answered: 0, blocked: 2, failed: 4 })
})

test("a bucket outside the range is left out", () => {
  const hours = [hour(START - HOUR_MS, { queries: 9 }), hour(START + 5 * HOUR_MS, { queries: 9 })]
  const points = hourlySeries(hours, START, START + HOUR_MS)
  assert.equal(points.length, 2)
  assert.ok(points.every((point) => point.answered === 0))
})

test("a `to` before `from` gives no points", () => {
  assert.deepEqual(hourlySeries([], START, START - 1), [])
})

test("each bucket meets its point under TZ=Asia/Kolkata", () => {
  const old = process.env.TZ
  process.env.TZ = "Asia/Kolkata"
  try {
    const now = Date.UTC(2026, 9, 18, 21, 40, 12, 345)
    assert.equal(new Date(now).getTimezoneOffset(), -330)
    const { from, to } = rangeOf("24h", now)
    // The server keys each bucket by the start of a UTC hour.
    const hours = Array.from({ length: 24 }, (_, index) =>
      hour(Date.UTC(2026, 9, 17, 22 + index, 0, 0), { queries: index + 1 }),
    )
    const points = hourlySeries(hours, from, to)
    assert.equal(points.length, 24)
    points.forEach((point, index) => {
      assert.equal(point.hour, hours[index]?.hour)
      assert.equal(point.answered, index + 1)
    })
  } finally {
    if (old === undefined) delete process.env.TZ
    else process.env.TZ = old
  }
})

test("the bars stack cached, answered, blocked and failed, each with its words and color", () => {
  assert.deepEqual(
    SERIES.map(({ key, label, meaning, color, swatch }) => [key, label, meaning, color, swatch]),
    ["cached", "answered", "blocked", "failed"].map((key) => [
      key,
      `overview.series.${key}`,
      `overview.meaning.${key}`,
      `var(--series-${key})`,
      `bg-series-${key}`,
    ]),
  )
})

// The swatch of the legend has the color of the bar: each one names the same
// token of app/globals.css.
test("the swatch of each part is the class of its color token", () => {
  for (const series of SERIES) {
    assert.equal(series.color, `var(--series-${series.key})`)
    assert.equal(series.swatch, `bg-series-${series.key}`)
  }
})

test("hasQueries is false for a range of empty hours", () => {
  assert.equal(hasQueries(hourlySeries([], START, START + 2 * HOUR_MS)), false)
  assert.equal(hasQueries([]), false)
})

test("hasQueries is true when one hour has a query of any part", () => {
  assert.equal(
    hasQueries(hourlySeries([hour(START + HOUR_MS, { queries: 1, failed: 1 })], START, START + 2 * HOUR_MS)),
    true,
  )
})

test("axisTicks of 24 hours marks every third hour", () => {
  withZone("UTC", () => {
    const points = hourlySeries([], START + HOUR_MS, START + 24 * HOUR_MS)
    assert.deepEqual(
      axisTicks(points, "24h"),
      [3, 6, 9, 12, 15, 18, 21, 24].map((hours) => START + hours * HOUR_MS),
    )
  })
})

test("axisTicks of 7 and 30 days marks the first hour of each day", () => {
  withZone("UTC", () => {
    const points = hourlySeries([], START - 5 * HOUR_MS, START + 50 * HOUR_MS)
    const days = [START, START + 24 * HOUR_MS, START + 48 * HOUR_MS]
    assert.deepEqual(axisTicks(points, "7d"), days)
    assert.deepEqual(axisTicks(points, "30d"), days)
  })
})

test("axisTicks marks the first hour of each local day under TZ=Asia/Kolkata", () => {
  const old = process.env.TZ
  process.env.TZ = "Asia/Kolkata"
  try {
    // The buckets are UTC hours, so a local day starts at 00:30.
    const ticks = axisTicks(hourlySeries([], START, START + 48 * HOUR_MS), "7d")
    assert.deepEqual(ticks, [Date.UTC(2026, 9, 18, 19), Date.UTC(2026, 9, 19, 19)])
    for (const tick of ticks) assert.equal(new Date(tick).getHours(), 0)
  } finally {
    if (old === undefined) delete process.env.TZ
    else process.env.TZ = old
  }
})

test("queriesSummary gives the busiest hour, and the hours with the most blocked and failed queries", () => {
  withZone("UTC", () => {
    const hours = [
      hour(START, { queries: 4, blocked: 3 }),
      hour(START + HOUR_MS, { queries: 9, blocked: 1, failed: 2 }),
      hour(START + 2 * HOUR_MS, { queries: 9, blocked: 3, failed: 1 }),
    ]
    assert.deepEqual(queriesSummary(hourlySeries(hours, START, START + 2 * HOUR_MS), "24h"), [
      { key: "overview.chart.summary", values: { queries: 9, time: "01:00" } },
      { key: "overview.chart.blockedSummary", values: { blocked: 3, time: "00:00" } },
      { key: "overview.chart.failedSummary", values: { failed: 2, time: "01:00" } },
    ])
  })
})

test("queriesSummary names no hour of blocked or failed queries where the range has none", () => {
  withZone("UTC", () => {
    const points = hourlySeries([hour(START + HOUR_MS, { queries: 5, cached: 2 })], START, START + 2 * HOUR_MS)
    assert.deepEqual(queriesSummary(points, "7d"), [
      { key: "overview.chart.summary", values: { queries: 5, time: "2026-10-18 01:00" } },
    ])
    assert.deepEqual(queriesSummary(hourlySeries([], START, START + HOUR_MS), "24h"), [])
  })
})

test("each line of the summary of the chart has a text with a place for each of its values", () => {
  withZone("UTC", () => {
    const points = hourlySeries([hour(START, { queries: 9, blocked: 3, failed: 2 })], START, START)
    const summary = queriesSummary(points, "24h")
    assert.equal(summary.length, 3)
    for (const { key, values } of summary) {
      const text = english(key)
      assert.equal(typeof text, "string", key)
      for (const name of Object.keys(values))
        assert.match(String(text), new RegExp(`\\{\\{${name}[,}]`), `${key}: ${name}`)
    }
  })
})

// The chart has the title of its panel as its name, and a line for a screen reader sums it up, as
// the chart of devices does.
test("the chart of queries has the title of its panel as its name, and a line for a screen reader", () => {
  const chart = readFileSync(new URL("../../../features/overview/queries-chart.tsx", import.meta.url), "utf8")
  assert.match(chart, /const title = t\("overview\.chart\.title"\)/)
  assert.match(chart, /<PanelSection title=\{title\} aside=\{<Legend \/>\}/)
  assert.match(chart, /<BarChart\s+data=\{points\}\s+title=\{title\}/)
  assert.match(chart, /<p className="sr-only">\s*\{queriesSummary\(points, range\)/)
})

// An hour that is only being counted is up to 10 seconds behind the query log, so it gives no note.
// An hour that is behind gives only what the last fold counted (decision 212 of the maintainer).
test("behindFrom gives no hour where no hour of the chart is behind", () => {
  const to = START + 3 * HOUR_MS
  assert.equal(behindFrom([], START, to), null)
  const hours = [hour(START, { queries: 4 }), hour(START + 3 * HOUR_MS, { queries: 9, counting: true })]
  assert.equal(behindFrom(hours, START, to), null)
})

test("behindFrom gives the oldest hour of the chart that is behind", () => {
  const to = START + 3 * HOUR_MS
  const newest = hour(START + 3 * HOUR_MS, { queries: 9, counting: true, behind: true })
  const before = hour(START + 2 * HOUR_MS, { queries: 9, counting: true, behind: true })
  assert.equal(behindFrom([hour(START, { queries: 4 }), newest], START, to), START + 3 * HOUR_MS)
  assert.equal(behindFrom([newest, before], START, to), START + 2 * HOUR_MS)
})

// The chart draws the hours from `from` up to and with `to`, so an hour outside them gives no note.
test("behindFrom leaves out an hour outside the range of the chart", () => {
  const late = hour(START + 4 * HOUR_MS, { queries: 9, counting: true, behind: true })
  const early = hour(START - HOUR_MS, { queries: 9, counting: true, behind: true })
  assert.equal(behindFrom([early, late], START, START + 3 * HOUR_MS), null)
})

// The hourly read leaves out an hour with no bucket before its first fold, so the latency read can
// be behind where no hour of the chart is. The chart then has the note with no hour (Zeus decision
// 218, Athena BH-A-002).
test("chartBehind names the oldest hour that is behind, else says the newest hours from the times", () => {
  const to = START + 3 * HOUR_MS
  const newest = hour(START + 3 * HOUR_MS, { queries: 9, counting: true, behind: true })
  assert.deepEqual(chartBehind([newest], START, to, false), { kind: "from", hour: START + 3 * HOUR_MS })
  assert.deepEqual(chartBehind([newest], START, to, true), { kind: "from", hour: START + 3 * HOUR_MS })
  assert.deepEqual(chartBehind([hour(START, { queries: 4 })], START, to, true), { kind: "newest" })
  assert.deepEqual(chartBehind([], START, to, true), { kind: "newest" })
  assert.equal(chartBehind([hour(START, { queries: 4, counting: true })], START, to, false), null)
})

// The note sits under the panel state, so it shows under the bars and under the line of an empty
// range, once the hours are read. The time of the hour does not wrap, as the time of the note of
// Response time. The page gives the chart the note of chartBehind, with `behind` of the times.
test("the chart of queries notes the counts that can be behind, also in an empty range", () => {
  const chart = readFileSync(new URL("../../../features/overview/queries-chart.tsx", import.meta.url), "utf8")
  const state = chart.indexOf("</PanelState>")
  const note = chart.indexOf("<BehindNote behind={behind} range={range} />")
  assert.ok(state > 0 && note > state, "the note is not under the state of the panel")
  assert.match(
    chart,
    /\{panel\.data !== null && behind !== null \? <BehindNote behind=\{behind\} range=\{range\} \/> : null\}/,
  )
  assert.match(
    chart,
    /if \(behind\.kind === "newest"\)\s*return <p className="text-muted-foreground text-sm">\{t\("overview\.chart\.behindNewest"\)\}<\/p>/,
  )
  assert.match(
    chart,
    /<p className="text-muted-foreground text-sm tabular-nums">\s*<Trans\s*i18nKey="overview\.chart\.behind"/,
  )
  assert.match(
    chart,
    /values=\{\{ time: hourTime\(behind\.hour, range\) \}\}\s*components=\{\{ time: <span className="whitespace-nowrap" \/> \}\}/,
  )
  assert.match(String(english("overview.chart.behind")), /<time>\{\{time\}\}<\/time>/)
  const page = readFileSync(new URL("../../../features/overview/page.tsx", import.meta.url), "utf8")
  assert.match(page, /const latencyBehind = latencyRead\.data\?\.behind === true/)
  assert.match(page, /chartBehind\(hoursData\.hours, hoursData\.from, hoursData\.to, latencyBehind\)/)
  assert.match(page, /<QueriesChart panel=\{series\} range=\{range\} behind=\{behind\} retry=\{retry\} \/>/)
})
