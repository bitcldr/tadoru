// Holds the tagline of the sidebar and the node name of the top bar to their rows of the table
// "Words on the screen" of the design of the shell (SHELL_WORDS).
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../helpers.ts"

// Rows of the table "Words on the screen" of the design page "The Shell" of the console: a key of
// common.json and its English text. The design leaves this repository (decision 918), so the test
// reads no page of it and copies the rows that it holds. A change of the table changes the design
// page, this copy and common.json together.
const SHELL_WORDS: readonly (readonly [string, string])[] = [
  ["app.tagline", "<ja>辿る</ja>, to trace a path to its end"],
  ["shell.node", "Node {{node}}"],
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
