// Holds the words of the blocking switch to the table "Words on the screen"
// of docs/03-filter/01-blocking-switch.md.
import assert from "node:assert/strict"
import { test } from "node:test"

import { CHOICES, changedPhrase, endPhrase } from "../../../lib/blocking/switch.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/03-filter/01-blocking-switch.md"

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
    changedPhrase({ kind: "off", seconds: 300 }).key,
    changedPhrase({ kind: "off", seconds: 3600 }).key,
    changedPhrase({ kind: "off-until-on" }).key,
    changedPhrase({ kind: "on" }).key,
  ]
  for (const key of given) assert.ok(keys.has(key), key)
})

test("the texts of one hour and one minute have a form for one", () => {
  assert.equal(english("blocking.changed.offHours_one"), "Blocking is off for {{count, number}} hour")
  assert.equal(english("blocking.changed.offMinutes_one"), "Blocking is off for {{count, number}} minute")
})
