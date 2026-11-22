// Holds the words of the blocking switch to WORDS, the table "Words on the screen" of its design.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { BlockingState } from "../../../lib/api/blocking.ts"
import { CHOICES, changedPhrase, endPhrase, innerPhrase } from "../../../lib/blocking/switch.ts"
import { PARITY_BLOCKLISTS_WORDS } from "../../fixtures/words/parity-blocklists.ts"
import { english } from "../../helpers.ts"

// A copy of the table "Words on the screen" of the design page "The Blocking Switch" of the
// console. The design leaves this repository, so the test reads no page of it. A
// change of the table changes the design page, this copy and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["blocking.on", "Blocking on"],
  ["blocking.off", "Blocking off"],
  ["blocking.other", "Blocking {{state}}"],
  ["blocking.left", "{{time}} left"],
  ["blocking.endsAt", "Turns on at {{time}}"],
  ["blocking.unknown", "Blocking state unknown"],
  ["blocking.stale", "The last read of the state failed, so it can be old."],
  ["blocking.loading", "Reading the state of blocking"],
  ["blocking.turnOn", "Turn on"],
  ["blocking.choice.fiveMinutes", "Turn off for 5 minutes"],
  ["blocking.choice.thirtyMinutes", "Turn off for 30 minutes"],
  ["blocking.choice.oneHour", "Turn off for 1 hour"],
  ["blocking.choice.untilOn", "Turn off until you turn it on"],
  ["blocking.changed.offMinutes", "Blocking is off for {{count, number}} minutes"],
  ["blocking.changed.offHours", "Blocking is off for {{count, number}} hours"],
  ["blocking.changed.offUntilOn", "Blocking is off until you turn it on"],
  ["blocking.changed.on", "Blocking is on"],
]

const SETTING_ON: BlockingState = { state: "on", enabled: true, in_force: "on" }
const SETTING_OFF: BlockingState = { state: "on", enabled: false, in_force: "off" }

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 16, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the rules give is in the table", () => {
  const keys = new Set(WORDS.map(([key]) => key))
  const given = [
    ...CHOICES.map((choice) => choice.label.key),
    endPhrase(0).key,
    changedPhrase({ kind: "off", seconds: 300 }, SETTING_ON).phrase.key,
    changedPhrase({ kind: "off", seconds: 3600 }, SETTING_ON).phrase.key,
    changedPhrase({ kind: "off-until-on" }, SETTING_ON).phrase.key,
    changedPhrase({ kind: "on" }, SETTING_ON).phrase.key,
  ]
  for (const key of given) assert.ok(keys.has(key), key)
})

test("each key that the rules of the setting off give is in the table of the setting off, with a text", () => {
  const rows = new Map(
    // The rows of the group setting-off: the words of the top bar and of the status icon while
    // the setting of blocking.toml turns blocking off.
    PARITY_BLOCKLISTS_WORDS.filter(([, , group]) => group === "setting-off").map(([key, text]) => [key, text]),
  )
  const given = [
    changedPhrase({ kind: "on" }, SETTING_OFF).phrase.key,
    changedPhrase({ kind: "off", seconds: 300 }, SETTING_OFF).phrase.key,
    changedPhrase({ kind: "off-until-on" }, SETTING_OFF).phrase.key,
    innerPhrase({ kind: "off", until: 0 })?.key,
    innerPhrase({ kind: "off", until: null })?.key,
    // The words that the bar and its popover draw.
    "blocking.settingOff",
    "blocking.setting.title",
    "blocking.setting.detail",
    "blocking.setting.open",
    "blocking.setting.turnInnerOn",
  ]
  for (const key of given) {
    assert.ok(key !== undefined)
    assert.ok(rows.has(key), key)
    assert.equal(english(key), rows.get(key), key)
  }
})

test("the texts of one hour and one minute have a form for one", () => {
  assert.equal(english("blocking.changed.offHours_one"), "Blocking is off for {{count, number}} hour")
  assert.equal(english("blocking.changed.offMinutes_one"), "Blocking is off for {{count, number}} minute")
})
