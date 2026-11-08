import assert from "node:assert/strict"
import { test } from "node:test"

import { type BlockingState, setBlockingState } from "../../../lib/api/blocking.ts"
import {
  CHOICES,
  changedPhrase,
  countdownOf,
  endOf,
  endPhrase,
  innerPhrase,
  switchAt,
  switchOf,
} from "../../../lib/blocking/switch.ts"
import { json, laterWord, stubFetch, withZone } from "../../helpers.ts"

// 2026-10-18 21:00:00 UTC.
const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)

// An answer of a server before 11.02 task 7, with no `enabled` and no
// `in_force`.
function older(state: Pick<BlockingState, "state" | "remaining_seconds">): BlockingState {
  return state as BlockingState
}

// The answers of a PUT, with the setting of blocking.toml on and off.
const SETTING_ON: BlockingState = { state: "on", enabled: true, in_force: "on" }
const SETTING_OFF: BlockingState = { state: "on", enabled: false, in_force: "off" }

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

test("changedPhrase gives the words of the toast of each change, as saved, while the setting is on", () => {
  const words = (change: Parameters<typeof changedPhrase>[0]) => {
    const changed = changedPhrase(change, SETTING_ON)
    assert.equal(changed.kind, "saved")
    return changed.phrase
  }
  assert.deepEqual(words({ kind: "off", seconds: 300 }), { key: "blocking.changed.offMinutes", values: { count: 5 } })
  assert.deepEqual(words({ kind: "off", seconds: 1800 }), { key: "blocking.changed.offMinutes", values: { count: 30 } })
  assert.deepEqual(words({ kind: "off", seconds: 3600 }), { key: "blocking.changed.offHours", values: { count: 1 } })
  assert.deepEqual(words({ kind: "off", seconds: 7200 }), { key: "blocking.changed.offHours", values: { count: 2 } })
  assert.deepEqual(words({ kind: "off-until-on" }), { key: "blocking.changed.offUntilOn", values: {} })
  assert.deepEqual(words({ kind: "on" }), { key: "blocking.changed.on", values: {} })
})

test("changedPhrase rounds a time that is not whole minutes up to the next minute", () => {
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 90 }, SETTING_ON).phrase, {
    key: "blocking.changed.offMinutes",
    values: { count: 2 },
  })
})

// The bar can be 15 seconds old, so the answer of the PUT, not the state on
// the screen, says whether the setting turns blocking off.
test("changedPhrase gives the info toast of the setting off where the answer has enabled false", () => {
  const offAnswer: BlockingState = { state: "off", enabled: false, in_force: "off", remaining_seconds: 300 }
  assert.deepEqual(changedPhrase({ kind: "on" }, SETTING_OFF), {
    phrase: { key: "blocking.changed.onSettingOff", values: {} },
    kind: "info",
  })
  assert.deepEqual(changedPhrase({ kind: "off", seconds: 300 }, offAnswer), {
    phrase: { key: "blocking.changed.offSettingOff", values: {} },
    kind: "info",
  })
  assert.deepEqual(changedPhrase({ kind: "off-until-on" }, { ...offAnswer, remaining_seconds: null }), {
    phrase: { key: "blocking.changed.offSettingOff", values: {} },
    kind: "info",
  })
})

test("changedPhrase reads an answer with no enabled, of an older server, as the setting on", () => {
  assert.deepEqual(changedPhrase({ kind: "on" }, older({ state: "on" })), {
    phrase: { key: "blocking.changed.on", values: {} },
    kind: "saved",
  })
  assert.deepEqual(changedPhrase({ kind: "off-until-on" }, older({ state: "off" })), {
    phrase: { key: "blocking.changed.offUntilOn", values: {} },
    kind: "saved",
  })
})

test("switchOf with enabled true gives the switch alone, on and off", () => {
  assert.deepEqual(switchOf({ state: "on", enabled: true, in_force: "on" }, NOW), { kind: "on" })
  assert.deepEqual(switchOf({ state: "off", enabled: true, in_force: "off", remaining_seconds: 60 }, NOW), {
    kind: "off",
    until: NOW + 60_000,
  })
})

test("switchOf with no enabled, of an older server, gives the switch alone, on and off", () => {
  assert.deepEqual(switchOf(older({ state: "on" }), NOW), { kind: "on" })
  assert.deepEqual(switchOf(older({ state: "off", remaining_seconds: 60 }), NOW), { kind: "off", until: NOW + 60_000 })
  assert.deepEqual(switchOf(older({ state: "off" }), NOW), { kind: "off", until: null })
})

test("switchOf with enabled false gives the setting off with the switch inside, on and off", () => {
  assert.deepEqual(switchOf({ state: "on", enabled: false, in_force: "off" }, NOW), {
    kind: "setting-off",
    inner: { kind: "on" },
  })
  assert.deepEqual(switchOf({ state: "off", enabled: false, in_force: "off", remaining_seconds: 60 }, NOW), {
    kind: "setting-off",
    inner: { kind: "off", until: NOW + 60_000 },
  })
  assert.deepEqual(switchOf({ state: "off", enabled: false, in_force: "off" }, NOW), {
    kind: "setting-off",
    inner: { kind: "off", until: null },
  })
  assert.deepEqual(switchOf({ state: "off", enabled: false, in_force: "off", remaining_seconds: 0 }, NOW), {
    kind: "setting-off",
    inner: { kind: "on" },
  })
  assert.deepEqual(switchOf({ state: laterWord("paused"), enabled: false, in_force: "off" }, NOW), {
    kind: "setting-off",
    inner: { kind: "other", state: "paused" },
  })
})

test("switchAt turns a timed off that ends under the setting into on, and the setting stays off", () => {
  const timed = { kind: "setting-off", inner: { kind: "off", until: NOW } } as const
  assert.deepEqual(switchAt(timed, NOW), { kind: "setting-off", inner: { kind: "on" } })
  assert.deepEqual(switchAt(timed, NOW + 1), { kind: "setting-off", inner: { kind: "on" } })
})

test("switchAt keeps the setting off as it is before the end, with no end, and with the switch on", () => {
  const before = { kind: "setting-off", inner: { kind: "off", until: NOW + 1 } } as const
  assert.equal(switchAt(before, NOW), before)
  const endless = { kind: "setting-off", inner: { kind: "off", until: null } } as const
  assert.equal(switchAt(endless, NOW), endless)
  const on = { kind: "setting-off", inner: { kind: "on" } } as const
  assert.equal(switchAt(on, NOW), on)
})

test("endOf gives the end of a timed off, also under the setting", () => {
  assert.equal(endOf({ kind: "off", until: NOW }), NOW)
  assert.equal(endOf({ kind: "setting-off", inner: { kind: "off", until: NOW } }), NOW)
  assert.equal(endOf({ kind: "off", until: null }), null)
  assert.equal(endOf({ kind: "setting-off", inner: { kind: "off", until: null } }), null)
  assert.equal(endOf({ kind: "setting-off", inner: { kind: "on" } }), null)
  assert.equal(endOf({ kind: "on" }), null)
  assert.equal(endOf(null), null)
})

test("innerPhrase says until when the switch under the setting is off", () => {
  // 2026-10-19 01:40 UTC is 21:40 in New York (UTC-4 in October).
  const until = Date.UTC(2026, 9, 19, 1, 40, 0)
  withZone("America/New_York", () => {
    assert.deepEqual(innerPhrase({ kind: "off", until }), {
      key: "blocking.setting.innerTill",
      values: { time: "21:40" },
    })
  })
  assert.deepEqual(innerPhrase({ kind: "off", until: null }), { key: "blocking.setting.innerUntilOn", values: {} })
  assert.equal(innerPhrase({ kind: "on" }), null)
  assert.equal(innerPhrase({ kind: "other", state: "paused" }), null)
})
