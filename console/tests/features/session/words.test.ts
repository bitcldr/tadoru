// Holds the words of the login and setup pages to the table "Words on the
// screen" of docs/01-foundation/03-session.md. Each key of the table has its
// text in common.json.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/01-foundation/03-session.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})
