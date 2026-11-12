// Holds the words of the server log to the table "Words on the screen" of
// docs/07-parity/05-server-log.md. Each key of the table has its text in common.json, and each key
// that the helpers of features/server-log/ give has a text.
import assert from "node:assert/strict"
import { test } from "node:test"

import { levelWord } from "../../../features/server-log/lines.ts"
import { SERVER_LOG_LEVELS, SERVER_LOG_RANGES } from "../../../lib/polling/server-log-filters.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/07-parity/05-server-log.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 50, `the table gave only ${rows.length} rows`)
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

test("each level and each range has its words", () => {
  for (const level of SERVER_LOG_LEVELS) {
    assert.equal(typeof english(levelWord(level).key), "string", level)
    assert.equal(typeof english(`serverLog.gives.${level}`), "string", level)
    assert.equal(typeof english(`serverLog.levelInfo.${level}`), "string", level)
  }
  for (const range of SERVER_LOG_RANGES) assert.equal(typeof english(`serverLog.range.${range}`), "string", range)
})

// Each value of a text is one that the page gives, so no text shows a bare {{value}}. "size" is the
// size of a page, which a full count of new lines reached.
test("each value of a text of the table is a count, a size or a time", () => {
  for (const [key, text] of wordsTable(FEATURE)) {
    for (const [, name] of text.matchAll(/\{\{(\w+)/g))
      assert.ok(name === "count" || name === "size" || name === "time", `${key}: ${name}`)
  }
})

// The words of the server log are all in the group serverLog, and the page name in nav.
test("the table holds the group of the page alone", () => {
  for (const [key] of wordsTable(FEATURE)) {
    assert.ok(key === "nav.serverLog" || key.startsWith("serverLog."), key)
  }
})
