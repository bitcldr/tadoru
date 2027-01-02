// Holds the words of the help and feedback links of the sidebar to SHELL_WORDS, its table of words.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../helpers.ts"

// The words of the shell that this test uses. Each row is a key of common.json and its English
// text. A change of a word changes this table and common.json together.
const SHELL_WORDS: readonly (readonly [string, string])[] = [
  ["shell.help", "Help"],
  ["shell.feedback", "Feedback"],
  ["shell.newTab", "(opens in a new tab)"],
]

test("the words of the help and feedback links are the lines of the words table of the shell", () => {
  const rows = new Map(SHELL_WORDS)
  for (const key of ["shell.help", "shell.feedback", "shell.newTab"]) {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    assert.equal(rows.get(key), text, key)
  }
})
