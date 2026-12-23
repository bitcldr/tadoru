// Holds common.json to PARITY_BLOCKLISTS_WORDS, the table of the words of the blocklists. Each row
// names the group of rows that adds or changes its key, and only the rows of a group that landed
// count. A group that lands adds its name to LANDED.
import assert from "node:assert/strict"
import { test } from "node:test"

import { PARITY_BLOCKLISTS_WORDS } from "../../fixtures/words/parity-blocklists.ts"
import { english } from "../../helpers.ts"

const LANDED = new Set([
  "action",
  "next-read",
  "known-list",
  "upload",
  "upload-form",
  "list-shrinks",
  "uploaded-row",
  "delete",
  "setting-off",
  "setting-blocking",
  "import",
  "private",
  "needs-admin",
  "unreached",
  "command-check",
  "gates",
])

function landedRows(): [string, string][] {
  return PARITY_BLOCKLISTS_WORDS.filter(([, , group]) => LANDED.has(group)).map(([key, text]): [string, string] => [
    key,
    text,
  ])
}

test("each row names its group", () => {
  const rows = PARITY_BLOCKLISTS_WORDS
  assert.ok(rows.length >= 100, `the tables gave only ${rows.length} rows`)
  for (const [key, , group] of rows) assert.match(group, /^[a-z]+(?:-[a-z]+)*$/, key)
})

test("each key of a landed group has the text of the table", () => {
  const rows = landedRows()
  assert.ok(rows.length >= 15, `the landed groups gave only ${rows.length} rows`)
  for (const [key, text] of rows) assert.equal(english(key), text, key)
})

test("no key of a landed group is both a text and the parent of other keys", () => {
  const keys = PARITY_BLOCKLISTS_WORDS.map(([key]) => key)
  for (const [key] of landedRows()) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, such as "1 block rule", in the key
// that ends in "_one".
test("each text with a count of a landed group has a form for one", () => {
  for (const [key, text] of landedRows()) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})
