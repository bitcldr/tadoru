// Holds common.json to PARITY_BLOCKLISTS_WORDS, the tables "Words on the screen" of the design of
// the blocklists of phase 07. Each row names the task that adds or changes its key, and only the
// rows of a task that landed count. A task that lands adds its number to LANDED.
import assert from "node:assert/strict"
import { test } from "node:test"

import { PARITY_BLOCKLISTS_WORDS } from "../../fixtures/words/parity-blocklists.ts"
import { english } from "../../helpers.ts"

const LANDED = new Set(["1", "3", "4a", "5b", "5c", "6", "7a", "7b", "8", "9", "10a"])

function landedRows(): [string, string][] {
  return PARITY_BLOCKLISTS_WORDS.filter(([, , task]) => LANDED.has(task)).map(([key, text]): [string, string] => [
    key,
    text,
  ])
}

test("each row names a task", () => {
  const rows = PARITY_BLOCKLISTS_WORDS
  assert.ok(rows.length >= 100, `the tables gave only ${rows.length} rows`)
  for (const [key, , task] of rows) assert.match(task, /^\d+[a-z]?$/, key)
})

test("each key of a landed task has the text of the table", () => {
  const rows = landedRows()
  assert.ok(rows.length >= 15, `the landed tasks gave only ${rows.length} rows`)
  for (const [key, text] of rows) assert.equal(english(key), text, key)
})

test("no key of a landed task is both a text and the parent of other keys", () => {
  const keys = PARITY_BLOCKLISTS_WORDS.map(([key]) => key)
  for (const [key] of landedRows()) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 block rule", in the key
// that ends in "_one".
test("each text with a count of a landed task has a form for one", () => {
  for (const [key, text] of landedRows()) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})
