// Holds the tagline of the sidebar and the node name of the top bar to their rows of SHELL_WORDS,
// the words of the shell.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../helpers.ts"

// The words of the shell that this test uses. Each row is a key of common.json and its English
// text. A change of a word changes this table and common.json together.
const SHELL_WORDS: readonly (readonly [string, string])[] = [
  ["app.tagline", "<ja>辿る</ja>, to trace a path to its end"],
  ["shell.node", "Node {{node}}"],
  ["shell.closed", "This account cannot open this page"],
  ["shell.askForRights", "An administrator can give you rights."],
]

// The line under "Tadoru" in the sidebar.
const tagline = english("app.tagline")

test("the tagline is the line of the words table of the shell", () => {
  const row = SHELL_WORDS.find(([key]) => key === "app.tagline")
  assert.deepEqual(row, ["app.tagline", tagline])
})

test("the tagline marks the word in Japanese, so the sidebar can give it lang", () => {
  assert.equal(tagline, "<ja>辿る</ja>, to trace a path to its end")
})

test("the tagline uses no em dash and no middle dot", () => {
  assert.doesNotMatch(String(tagline), /[—·]/)
})

test("the node name of the top bar is the line of the words table of the shell", () => {
  const row = SHELL_WORDS.find(([key]) => key === "shell.node")
  assert.deepEqual(row, ["shell.node", english("shell.node")])
  assert.equal(english("shell.node"), "Node {{node}}")
})

test("the old line of the node under the tagline is gone", () => {
  assert.equal(english("app.node"), undefined)
  assert.equal(
    SHELL_WORDS.some(([key]) => key === "app.node"),
    false,
  )
})

test("the words of a closed page are the lines of the words table of the shell", () => {
  for (const key of ["shell.closed", "shell.askForRights"]) {
    assert.deepEqual(
      SHELL_WORDS.find(([name]) => name === key),
      [key, english(key)],
    )
  }
})
