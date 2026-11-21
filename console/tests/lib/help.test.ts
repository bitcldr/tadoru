// Holds the words of the help link of the sidebar to the table of words of the design page "The
// Shell" of the console.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../helpers.ts"

// Rows of the table "Words on the screen" of the design page "The Shell" of the console: a key of
// common.json and its English text. The tests read no page of the design (decision 918), so the
// rows are copied here. A change of the table changes the design page, this copy and common.json
// together.
const SHELL_WORDS: readonly (readonly [string, string])[] = [
  ["shell.help", "Help"],
  ["shell.newTab", "(opens in a new tab)"],
]

test("the words of the help link are the lines of the words table of the shell", () => {
  const rows = new Map(SHELL_WORDS)
  for (const key of ["shell.help", "shell.newTab"]) {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    assert.equal(rows.get(key), text, key)
  }
})
