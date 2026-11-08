// Holds the words of the blocking switch to the table "Words on the screen"
// of docs/03-filter/01-blocking-switch.md.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { BlockingState } from "../../../lib/api/blocking.ts"
import { CHOICES, changedPhrase, endPhrase, innerPhrase } from "../../../lib/blocking/switch.ts"
import { english, taskWordsTable, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/03-filter/01-blocking-switch.md"
// The words of the setting off of blocking.toml, from 03-blocklists.md task 8.
const SETTING_FEATURE = "docs/07-parity/03-blocklists.md"

const SETTING_ON: BlockingState = { state: "on", enabled: true, in_force: "on" }
const SETTING_OFF: BlockingState = { state: "on", enabled: false, in_force: "off" }

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 16, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the rules give is in the table", () => {
  const keys = new Set(wordsTable(FEATURE).map(([key]) => key))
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

test("each key that the rules of the setting off give is in the table of task 8, with a text", () => {
  const rows = new Map(
    taskWordsTable(SETTING_FEATURE)
      .filter(([, , task]) => task === "8")
      .map(([key, text]) => [key, text]),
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
