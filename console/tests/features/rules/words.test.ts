// Holds the words of the Rules page to the table "Words on the screen" of
// docs/03-filter/04-rules.md. Each key of the table has its text in
// common.json, and each key that the helpers of features/rules/ can give, or that
// the page builds from a list or a mode, has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Phrase } from "../../../lib/phrase.ts"
import { MODES, patternInputs, patternOf } from "../../../features/rules/entries.ts"
import { nameEntryOf, otherListLine } from "../../../lib/blocking/names.ts"
import { summaryOf } from "../../../features/rules/summary.ts"
import { emptyPhrase, RULE_LISTS, RULE_TABS, totalsOf } from "../../../features/rules/view.ts"
import { initialLists } from "../../../lib/drafts/lists-draft.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/03-filter/04-rules.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 70, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = wordsTable(FEATURE).map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("each text with a count has a form for one", () => {
  for (const [key, text] of wordsTable(FEATURE)) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

function hasText(phrase: Phrase | string) {
  const key = typeof phrase === "string" ? phrase : phrase.key
  assert.equal(typeof english(key), "string", key)
}

test("each key that the helpers give has a text", () => {
  for (const tab of RULE_TABS) {
    hasText(tab.label)
    hasText(emptyPhrase(tab.id, ""))
  }
  hasText(emptyPhrase("block", "ads"))
  for (const total of totalsOf(initialLists(RULE_LISTS, "blocking"))) hasText(total)
  for (const action of ["block", "allow"]) {
    for (const invert of [false, true]) {
      for (const mode of [undefined, ...MODES]) {
        const summary = summaryOf({ pattern: "x", action, invert, mode, block_v4: "0.0.0.0" })
        hasText(summary.key)
        if (summary.answer) hasText(`rules.summary.mode.${summary.answer.mode}`)
      }
    }
  }
  for (const key of ["everyType", "everyGroup", "mode.addressNone"]) hasText(`rules.summary.${key}`)
  for (const list of ["block", "allow"] as const) {
    const line = otherListLine(list, "a.example", ["a.example"])
    assert.ok(line)
    hasText(line)
  }
  const taken = nameEntryOf({ name: "a.example", note: "" }, ["a.example"])
  const removed = nameEntryOf({ name: "a.example", note: "" }, ["a.example"], undefined, ["a.example"])
  const empty = patternOf({ ...patternInputs(), pattern: " " })
  for (const built of [taken, removed, empty]) {
    assert.ok(!built.ok)
    for (const error of Object.values(built.errors)) hasText(error)
  }
})

test("the dialog of a pattern names each action and each answer", () => {
  for (const action of ["block", "allow"]) hasText(`rules.dialog.actionOf.${action}`)
  for (const mode of MODES) hasText(`rules.dialog.modeOf.${mode}`)
  for (const key of ["pattern", "invert", "answer", "types", "groups", "address", "note", "name"]) {
    hasText(`rules.dialog.help.${key}`)
  }
})
