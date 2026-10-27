import assert from "node:assert/strict"
import { test } from "node:test"

import { dataWords } from "../../../lib/zones/record-text.ts"

test("dataWords splits data into words and keeps the raw text of each", () => {
  const words = dataWords('10  mail.home.arpa. "v=spf1 -all" first\\.last.home.arpa.')
  assert.deepEqual(
    words?.map((word) => [word.raw, word.quoted, word.text]),
    [
      ["10", false, "10"],
      ["mail.home.arpa.", false, "mail.home.arpa."],
      ['"v=spf1 -all"', true, "v=spf1 -all"],
      ["first\\.last.home.arpa.", false, "first.last.home.arpa."],
    ],
  )
  assert.deepEqual(dataWords("   "), [])
})

test("dataWords reads the escapes of a quoted string", () => {
  assert.deepEqual(
    dataWords('"say \\"hi\\"" "a\\\\b" "a\\009b" "caf\\195\\169" ""')?.map((word) => word.text),
    ['say "hi"', "a\\b", "a\tb", "café", ""],
  )
})

test("dataWords gives null for a quote that does not close, a backslash at the end and a byte past 255", () => {
  assert.equal(dataWords('"open'), null)
  assert.equal(dataWords("word\\"), null)
  assert.equal(dataWords('"\\256"'), null)
})

test("a word whose bytes are not UTF-8 has no text", () => {
  const words = dataWords('"\\255\\254" ok')
  assert.equal(words?.[0]?.text, null)
  assert.equal(words?.[1]?.text, "ok")
})
