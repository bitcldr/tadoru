import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import {
  deviceSeries,
  devicesEmpty,
  devicesNote,
  devicesSampleNote,
  devicesSummary,
  pointAt,
  uncountedSpans,
} from "../../../features/overview/device-series.ts"
import { axisTicks } from "../../../features/overview/series.ts"
import { english, withZone } from "../../helpers.ts"

const HOUR_MS = 3_600_000
const START = Date.UTC(2026, 9, 18, 0, 0, 0)
const at = (index: number) => START + index * HOUR_MS

function hour(time: number, counts: Partial<Hour>): Hour {
  return {
    hour: time,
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

test("the devices have one point per hour from `from` to `to`", () => {
  const hours = [hour(at(1), { queries: 30, devices: 4 })]
  assert.deepEqual(deviceSeries(hours, START, at(2) + 1234), [
    { hour: at(0), devices: 0, sampled: false },
    { hour: at(1), devices: 4, sampled: false },
    { hour: at(2), devices: 0, sampled: false },
  ])
})

// An hour with no question had no device that asked. An hour with questions and no count is not
// known: an older release counted it, `store_clients` was off, or no question named a client.
test("an hour with questions and no count of devices is not known, and an hour with none is 0", () => {
  const hours = [hour(at(0), { queries: 12 }), hour(at(1), { queries: 0 })]
  assert.deepEqual(deviceSeries(hours, START, at(1)), [
    { hour: at(0), devices: null, sampled: false },
    { hour: at(1), devices: 0, sampled: false },
  ])
})

test("devicesNote names the hours with questions and no count, and is null without them", () => {
  assert.equal(devicesNote(deviceSeries([hour(at(0), { queries: 5, devices: 2 })], START, at(1))), null)
  const unknown = deviceSeries([hour(at(0), { queries: 5 }), hour(at(1), { queries: 3, devices: 1 })], START, at(1))
  assert.deepEqual(devicesNote(unknown), { key: "overview.devicesNote", values: {} })
})

test("devicesEmpty gives the line of a range with no count of devices to draw", () => {
  // No question in the range.
  assert.deepEqual(devicesEmpty(deviceSeries([], START, at(1))), { key: "overview.noQueries", values: {} })
  // Questions, and no hour with a count: the note takes the place of the chart.
  assert.deepEqual(devicesEmpty(deviceSeries([hour(at(0), { queries: 5 })], START, START)), {
    key: "overview.devicesNote",
    values: {},
  })
  // One hour with a count draws the chart.
  assert.equal(devicesEmpty(deviceSeries([hour(at(0), { queries: 5, devices: 1 })], START, START)), null)
})

// The chart marks each run of hours that were not counted with a band, so an hour that is not
// known looks different from an hour with no device.
test("uncountedSpans gives each run of hours that were not counted, oldest first", () => {
  const hours = [
    hour(at(0), { queries: 5 }),
    hour(at(1), { queries: 5 }),
    hour(at(2), { queries: 5, devices: 2 }),
    hour(at(4), { queries: 5 }),
  ]
  assert.deepEqual(uncountedSpans(deviceSeries(hours, START, at(5))), [
    { from: at(0), to: at(1) },
    { from: at(4), to: at(4) },
  ])
  assert.deepEqual(uncountedSpans(deviceSeries([hour(at(0), { queries: 5, devices: 1 })], START, at(3))), [])
})

// The tooltip of Recharts gives the label of the active hour. The tip takes its point from the
// label, so an hour that was not counted still has its tip, with "Not counted".
test("pointAt gives the point of the active hour, also for an hour that was not counted", () => {
  const points = deviceSeries([hour(at(1), { queries: 5 }), hour(at(2), { queries: 5, devices: 3 })], START, at(2))
  assert.deepEqual(pointAt(points, at(1)), { hour: at(1), devices: null, sampled: false })
  assert.deepEqual(pointAt(points, String(at(2))), { hour: at(2), devices: 3, sampled: false })
  assert.equal(pointAt(points, undefined), undefined)
  assert.equal(pointAt(points, at(9)), undefined)
})

test("devicesSummary gives the busiest hour and the count of hours that were not counted", () => {
  withZone("UTC", () => {
    const hours = [
      hour(at(0), { queries: 5, devices: 2 }),
      hour(at(1), { queries: 5, devices: 7 }),
      hour(at(2), { queries: 5, devices: 7 }),
      hour(at(3), { queries: 5 }),
    ]
    assert.deepEqual(devicesSummary(deviceSeries(hours, START, at(3)), "24h"), [
      { key: "overview.devicesSummary", values: { devices: 7, time: "01:00" } },
      { key: "overview.devicesUncounted", values: { count: 1 } },
    ])
    assert.deepEqual(devicesSummary(deviceSeries([hour(at(0), { queries: 5, devices: 2 })], START, at(0)), "7d"), [
      { key: "overview.devicesSummary", values: { devices: 2, time: "2026-10-18 00:00" } },
    ])
  })
})

test("the time axis of the devices names the same hours as the chart of queries", () => {
  withZone("UTC", () => {
    const points = deviceSeries([], START, at(23))
    assert.deepEqual(
      axisTicks(points, "24h").map((time) => new Date(time).getUTCHours()),
      [0, 3, 6, 9, 12, 15, 18, 21],
    )
  })
})

// The bars of the devices take the color token --series-devices. The style sheet, which happy-dom
// does not apply, gives the token a gray in each theme and a color class for the legend.
test("the color of the devices is a token of the style sheet in both themes", () => {
  const css = readFileSync(new URL("../../../app/globals.css", import.meta.url), "utf8")
  assert.match(css, /--series-devices: #525252;/)
  assert.match(css, /--series-devices: #d4d4d4;/)
  assert.match(css, /--color-series-devices: var\(--series-devices\);/)
})

test("each line of the summary of the devices has a text with a place for each of its values", () => {
  withZone("UTC", () => {
    const summary = devicesSummary(
      deviceSeries([hour(at(0), { queries: 5, devices: 2 }), hour(at(1), { queries: 5 })], START, at(1)),
      "24h",
    )
    assert.equal(summary.length, 2)
    for (const { key, values } of summary) {
      const text = english(key)
      assert.equal(typeof text, "string", key)
      for (const name of Object.keys(values))
        assert.match(String(text), new RegExp(`\\{\\{${name}[,}]`), `${key}: ${name}`)
    }
  })
})

test("each word of the devices panel has a text", () => {
  for (const key of [
    "overview.devices",
    "overview.devicesNote",
    "overview.devicesCount",
    "overview.devicesUnknown",
    "overview.devicesSummary",
    "overview.devicesUncounted_one",
    "overview.devicesUncounted",
  ]) {
    assert.equal(typeof english(key), "string", key)
  }
})

// The count of an hour rests on its kept rows, so it can be lower than the truth.
test("an hour is sampled where it has a count and kept is not all", () => {
  const points = deviceSeries(
    [
      hour(at(0), { queries: 10, devices: 2, kept: "all" }),
      hour(at(1), { queries: 10, devices: 2, kept: "one_in", one_in: 10 }),
      hour(at(2), { queries: 10, devices: 2, kept: "mixed" }),
      hour(at(3), { queries: 10, devices: 2, kept: "counts_alone" }),
      hour(at(4), { queries: 10, kept: "counts_alone" }),
      hour(at(5), { queries: 0, kept: "one_in", one_in: 10 }),
    ],
    at(0),
    at(6),
  )
  assert.deepEqual(
    points.map((point) => point.sampled),
    [false, true, true, true, false, false, false],
  )
  assert.deepEqual(devicesSampleNote(points), { key: "overview.sample.devices", values: {} })
  assert.equal(devicesSampleNote(points.filter((point) => !point.sampled)), null)
})

test("the note of hours that were not counted names the sample as a cause", () => {
  const note = String(english("overview.devicesNote"))
  assert.match(note, /no query of the hour names a device/)
  assert.match(note, /"Keep one query in" kept no row in the hour/)
})
