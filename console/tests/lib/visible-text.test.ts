import assert from "node:assert/strict"
import { test } from "node:test"

import { visibleText } from "../../lib/visible-text.ts"

test("each control and format character becomes a visible escape", () => {
  assert.equal(visibleText("a\u202Eb\nc\u0000"), "a\\u{202E}b\\u{A}c\\u{0}")
  assert.equal(visibleText("zero\u200Bwidth\tand\u0001"), "zero\\u{200B}width\\u{9}and\\u{1}")
})

test("a text with no hidden character stays as it is, also outside ASCII", () => {
  for (const text of ["", "Prohibited", "bücher.example", "名前", "emoji 😀"]) assert.equal(visibleText(text), text)
})
