import assert from "node:assert/strict"
import { test } from "node:test"

import { setBlockingState } from "../../../lib/api/blocking.ts"
import { CHOICES, changedPhrase, countdownOf, endPhrase, switchAt, switchOf } from "../../../lib/blocking/switch.ts"
import { json, laterWord, stubFetch, withZone } from "../../helpers.ts"

// 2026-10-18 21:00:00 UTC.
const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)

test("switchOf gives on, and leaves out a time left", () => {
  assert.deepEqual(switchOf({ state: "on", enabled: true, in_force: "on" }, NOW), { kind: "on" })
  assert.deepEqual(switchOf({ state: "on", enabled: true, in_force: "on", remaining_seconds: 30 }, NOW), { kind: "on" })
})

test("switchOf gives an off that ends at the time of the read plus the time left", () => {
  assert.deepEqual(switchOf({ state: "off", enabled: true, in_force: "off", remaining_seconds: 272 }, NOW), {
    kind: "off",
    until: NOW + 272_000,
  })
})

test("switchOf gives an off with no end when the time left is absent", () => {
  assert.deepEqual(switchOf({ state: "off", enabled: true, in_force: "off" }, NOW), { kind: "off", until: null })
  assert.deepEqual(switchOf({ state: "off", enabled: true, in_force: "off", remaining_seconds: null }, NOW), {
    kind: "off",
    until: null,
  })
})

// The server rounds the time left down, so an off with 0 seconds left ends
// within the second. The switch shows on, and asks for no second read.
test("switchOf gives on for an off with 0 seconds left", () => {
  assert.deepEqual(switchOf({ state: "off", enabled: true, in_force: "off", remaining_seconds: 0 }, NOW), {
    kind: "on",
  })
  assert.deepEqual(
    switchAt(switchOf({ state: "off", enabled: true, in_force: "off", remaining_seconds: 0 }, NOW), NOW),
    { kind: "on" },
  )
})

test("switchOf keeps a state that the console does not know", () => {
  assert.deepEqual(switchOf({ state: laterWord("paused"), enabled: true, in_force: "off" }, NOW), {
    kind: "other",
    state: "paused",
  })
})

test("switchAt turns an off at or past its end into on", () => {
  assert.deepEqual(switchAt({ kind: "off", until: NOW }, NOW), { kind: "on" })
  assert.deepEqual(switchAt({ kind: "off", until: NOW - 1 }, NOW), { kind: "on" })
})

test("switchAt keeps an off before its end, an off with no end, on and other", () => {
  const before = { kind: "off", until: NOW + 1 } as const
  assert.equal(switchAt(before, NOW), before)
  const endless = { kind: "off", until: null } as const
  assert.equal(switchAt(endless, NOW), endless)
  const on = { kind: "on" } as const
  assert.equal(switchAt(on, NOW), on)
  const other = { kind: "other", state: "paused" } as const
  assert.equal(switchAt(other, NOW), other)
})

test("countdownOf gives minutes and seconds below one hour", () => {
  assert.equal(countdownOf(NOW + 272_000, NOW), "4:32")
  assert.equal(countdownOf(NOW + 59 * 60_000 + 59_000, NOW), "59:59")
})

test("countdownOf rounds the seconds up, so 0:00 never shows while blocking is off", () => {
  assert.equal(countdownOf(NOW + 200, NOW), "0:01")
  assert.equal(countdownOf(NOW + 271_001, NOW), "4:32")
})

test("countdownOf rounds up across a minute and an hour", () => {
  assert.equal(countdownOf(NOW + 60_000, NOW), "1:00")
  assert.equal(countdownOf(NOW + 59_001, NOW), "1:00")
  assert.equal(countdownOf(NOW + 59_000, NOW), "0:59")
  assert.equal(countdownOf(NOW + 3_599_001, NOW), "1:00:00")
  assert.equal(countdownOf(NOW + 3_599_000, NOW), "59:59")
})

test("countdownOf gives hours from one hour", () => {
  assert.equal(countdownOf(NOW + 3_600_000, NOW), "1:00:00")
  assert.equal(countdownOf(NOW + 86_400_000, NOW), "24:00:00")
  assert.equal(countdownOf(NOW + 3_725_000, NOW), "1:02:05")
})

test("countdownOf gives 0:00 at and past the end", () => {
  assert.equal(countdownOf(NOW, NOW), "0:00")
  assert.equal(countdownOf(NOW - 5_000, NOW), "0:00")
})

test("endPhrase gives the end time in the local time of the browser", () => {
  // 2026-10-19 01:40 UTC is 21:40 in New York (UTC-4 in October).
  const until = Date.UTC(2026, 9, 19, 1, 40, 0)
  withZone("America/New_York", () => {
    assert.deepEqual(endPhrase(until), { key: "blocking.endsAt", values: { time: "21:40" } })
  })
})

test("the four choices are in the order of the page map, with their words", () => {
  assert.deepEqual(
    CHOICES.map((choice) => [choice.label.key, choice.change]),
    [
      ["blocking.choice.fiveMinutes", { kind: "off", seconds: 300 }],
      ["blocking.choice.thirtyMinutes", { kind: "off", seconds: 1800 }],
      ["blocking.choice.oneHour", { kind: "off", seconds: 3600 }],
      ["blocking.choice.untilOn", { kind: "off-until-on" }],
    ],
  )
})

test("each choice sends the body of the page map", async () => {
  const bodies: unknown[] = []
  for (const choice of CHOICES) {
    const { calls, send } = stubFetch(() => json({ state: "off" }))
    await setBlockingState(choice.change, send)
    bodies.push(JSON.parse(String(calls[0]?.init.body)))
  }
  assert.deepEqual(bodies, [
    { disabled: true, seconds: 300 },
    { disabled: true, seconds: 1800 },
    { disabled: true, seconds: 3600 },
    { disabled: true },
  ])
})

test("changedPhrase gives the words of the toast of each change", () => {
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 300 }), {
    key: "blocking.changed.offMinutes",
    values: { count: 5 },
  })
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 1800 }), {
    key: "blocking.changed.offMinutes",
    values: { count: 30 },
  })
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 3600 }), {
    key: "blocking.changed.offHours",
    values: { count: 1 },
  })
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 7200 }), {
    key: "blocking.changed.offHours",
    values: { count: 2 },
  })
  assert.deepEqual(changedPhrase({ kind: "off-until-on" }), { key: "blocking.changed.offUntilOn", values: {} })
  assert.deepEqual(changedPhrase({ kind: "on" }), { key: "blocking.changed.on", values: {} })
})

test("changedPhrase rounds a time that is not whole minutes up to the next minute", () => {
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 90 }), {
    key: "blocking.changed.offMinutes",
    values: { count: 2 },
  })
})
