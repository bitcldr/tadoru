import assert from "node:assert/strict"
import { test } from "node:test"

import {
  durationParts,
  formatAge,
  formatAgo,
  formatBytes,
  formatClock,
  formatCount,
  formatDateTime,
  formatDay,
  formatDayClock,
  formatDuration,
  formatHour,
  formatHourOfDate,
  formatShare,
  spanParts,
} from "../../lib/format.ts"
import { withZone } from "../helpers.ts"

// 2026-10-18 21:40:12.345 UTC. A test of a time of day sets the zone UTC
// itself.
const AT = Date.UTC(2026, 9, 18, 21, 40, 12, 345)

test("formatCount groups the thousands", () => {
  assert.equal(formatCount(48210, "en"), "48,210")
  assert.equal(formatCount(0, "en"), "0")
  assert.equal(formatCount(1234567, "en"), "1,234,567")
})

test("formatShare gives a share with one decimal", () => {
  assert.equal(formatShare(18, 100, "en"), "18.0%")
  assert.equal(formatShare(1, 3, "en"), "33.3%")
  assert.equal(formatShare(5, 5, "en"), "100.0%")
})

test("formatShare of a whole of 0 gives 0%", () => {
  assert.equal(formatShare(0, 0, "en"), "0%")
  assert.equal(formatShare(7, 0, "en"), "0%")
})

test("formatDuration gives tenths of a millisecond below 1 ms", () => {
  assert.equal(formatDuration(80, "en"), "0.1 ms")
  assert.equal(formatDuration(450, "en"), "0.5 ms")
})

// "0.0 ms" would say that an answer took no time, so a time under 0.05
// ms, 0 included, gives "<0.1 ms".
test("formatDuration gives <0.1 ms for a time that rounds to 0.0 ms", () => {
  assert.equal(formatDuration(0, "en"), "<0.1 ms")
  assert.equal(formatDuration(30, "en"), "<0.1 ms")
  assert.equal(formatDuration(49, "en"), "<0.1 ms")
  assert.equal(formatDuration(50, "en"), "0.1 ms")
  assert.deepEqual(durationParts(0, "en"), { value: "<0.1", unit: "ms" })
  assert.deepEqual(durationParts(30, "en"), { value: "<0.1", unit: "ms" })
  assert.equal(formatDuration(30, "de"), "<0,1 ms")
})

test("formatDuration and durationParts use the decimal mark of the language", () => {
  assert.equal(formatDuration(450, "de"), "0,5 ms")
  assert.deepEqual(durationParts(450, "de"), { value: "0,5", unit: "ms" })
})

test("formatDuration gives whole milliseconds below 1 second", () => {
  assert.equal(formatDuration(1000, "en"), "1 ms")
  assert.equal(formatDuration(14_000, "en"), "14 ms")
  assert.equal(formatDuration(14_400, "en"), "14 ms")
  assert.equal(formatDuration(999_000, "en"), "999 ms")
})

test("formatDuration gives seconds with one decimal from 1 second", () => {
  assert.equal(formatDuration(999_600, "en"), "1.0 s")
  assert.equal(formatDuration(1_200_000, "en"), "1.2 s")
  assert.equal(formatDuration(3_000_000, "en"), "3.0 s")
})

// The cards draw the unit smaller than the number, so the parts must join
// back into the text of formatDuration.
test("durationParts gives the number and the unit of formatDuration apart", () => {
  assert.deepEqual(durationParts(450, "en"), { value: "0.5", unit: "ms" })
  assert.deepEqual(durationParts(14_400, "en"), { value: "14", unit: "ms" })
  assert.deepEqual(durationParts(1_200_000, "en"), { value: "1.2", unit: "s" })
  for (const microseconds of [0, 30, 80, 999_000, 999_600, 3_000_000]) {
    const { value, unit } = durationParts(microseconds, "en")
    assert.equal(`${value} ${unit}`, formatDuration(microseconds, "en"))
  }
})

test("formatClock gives the time of day in the zone of the machine", () => {
  withZone("UTC", () => {
    assert.equal(formatClock(AT), "21:40:12")
  })
})

test("formatDateTime gives the date and the time of day", () => {
  withZone("UTC", () => {
    assert.equal(formatDateTime(AT), "2026-10-18 21:40:12")
  })
})

test("formatHour gives the hour of the day, for the axis of a short range", () => {
  withZone("UTC", () => {
    assert.equal(formatHour(Date.UTC(2026, 9, 18, 21)), "21:00")
    assert.equal(formatHour(Date.UTC(2026, 9, 18, 0)), "00:00")
  })
})

test("formatDay gives the month and the day, for the axis of a long range", () => {
  withZone("UTC", () => {
    assert.equal(formatDay(AT, "en"), "Oct 18")
  })
})

test("formatHourOfDate gives the date and the hour, for the tip of a bar", () => {
  withZone("UTC", () => {
    assert.equal(formatHourOfDate(Date.UTC(2026, 9, 18, 21)), "2026-10-18 21:00")
  })
})

test("formatDayClock gives the month, the day and the time of day", () => {
  withZone("UTC", () => {
    assert.equal(formatDayClock(Date.UTC(2026, 9, 18, 21, 40, 12)), "10-18 21:40:12")
  })
})

test("formatBytes gives kB, MB or GB, with one decimal at most", () => {
  assert.equal(formatBytes(0, "en"), "0 kB")
  assert.equal(formatBytes(999, "en"), "1 kB")
  assert.equal(formatBytes(40, "en"), "0 kB")
  assert.equal(formatBytes(1_500, "en"), "1.5 kB")
  assert.equal(formatBytes(3_200_000, "en"), "3.2 MB")
  assert.equal(formatBytes(2_000_000_000, "en"), "2 GB")
})

test("formatBytes picks the unit after the rounding, so it never says 1,000 kB", () => {
  assert.equal(formatBytes(999_949, "en"), "999.9 kB")
  assert.equal(formatBytes(999_950, "en"), "1 MB")
  assert.equal(formatBytes(999_999_999, "en"), "1 GB")
  assert.equal(formatBytes(1_000_000, "en"), "1 MB")
})

test("formatAgo gives the largest unit that the time fills once", () => {
  const now = AT
  assert.equal(formatAgo(now, now, "en"), "now")
  assert.equal(formatAgo(now - 12_400, now, "en"), "12 seconds ago")
  assert.equal(formatAgo(now - 59_999, now, "en"), "59 seconds ago")
  assert.equal(formatAgo(now - 60_000, now, "en"), "1 minute ago")
  assert.equal(formatAgo(now - 2 * 60_000 - 30_000, now, "en"), "2 minutes ago")
  assert.equal(formatAgo(now - 3 * 3_600_000, now, "en"), "3 hours ago")
  assert.equal(formatAgo(now - 24 * 3_600_000, now, "en"), "1 day ago")
  assert.equal(formatAgo(now - 25.5 * 3_600_000, now, "en"), "1 day ago")
  assert.equal(formatAgo(now - 5 * 24 * 3_600_000, now, "en"), "5 days ago")
})

test("formatAgo of a time after now gives now", () => {
  assert.equal(formatAgo(AT + 5_000, AT, "en"), "now")
})

// A key can be years old, and "1,095 days ago" is hard to read.
test("formatAge gives days, then months from two months on, then years from two years on", () => {
  const day = 24 * 3_600_000
  const age = (days: number) => formatAge(AT - days * day, AT, "en")
  assert.equal(formatAge(AT + 5_000, AT, "en"), "now")
  assert.equal(formatAge(AT - 3 * 3_600_000, AT, "en"), "3 hours ago")
  assert.equal(age(1), "1 day ago")
  assert.equal(age(60), "60 days ago")
  assert.equal(age(61), "2 months ago")
  assert.equal(age(250), "8 months ago")
  assert.equal(age(730), "23 months ago")
  assert.equal(age(731), "2 years ago")
  assert.equal(age(1_095), "2 years ago")
  assert.equal(age(1_096), "3 years ago")
})

// A time left in seconds, in its two largest units. The page
// shows "23 h 56 min", not "86,200 s". The parts round down, because a time
// left must not say more than is left.
test("spanParts gives the two largest units of a time in seconds", () => {
  assert.deepEqual(spanParts(86_200), [
    { unit: "hour", count: 23 },
    { unit: "minute", count: 56 },
  ])
  assert.deepEqual(spanParts(212), [
    { unit: "minute", count: 3 },
    { unit: "second", count: 32 },
  ])
  assert.deepEqual(spanParts(518_390), [
    { unit: "day", count: 5 },
    { unit: "hour", count: 23 },
  ])
  assert.deepEqual(spanParts(45), [{ unit: "second", count: 45 }])
})

test("spanParts leaves out a second part of 0, and goes no lower", () => {
  assert.deepEqual(spanParts(3_600), [{ unit: "hour", count: 1 }])
  assert.deepEqual(spanParts(3_605), [{ unit: "hour", count: 1 }])
  assert.deepEqual(spanParts(86_400 + 1_800), [{ unit: "day", count: 1 }])
  assert.deepEqual(spanParts(60), [{ unit: "minute", count: 1 }])
})

test("spanParts gives 0 seconds for 0, a negative time and a fraction under one", () => {
  assert.deepEqual(spanParts(0), [{ unit: "second", count: 0 }])
  assert.deepEqual(spanParts(-5), [{ unit: "second", count: 0 }])
  assert.deepEqual(spanParts(0.4), [{ unit: "second", count: 0 }])
  assert.deepEqual(spanParts(59.9), [{ unit: "second", count: 59 }])
})
