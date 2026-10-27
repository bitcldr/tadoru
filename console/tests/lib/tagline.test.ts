// Holds the tagline of the sidebar and the node name of the top bar to the
// table "Words on the screen" of docs/01-foundation/01-shell.md.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english, wordsTable } from "../helpers.ts"

const FEATURE = "docs/01-foundation/01-shell.md"

// The line under "Tadoru" in the sidebar.
const tagline = english("app.tagline")

test("the tagline is the line of the words table of the shell", () => {
  const row = wordsTable(FEATURE).find(([key]) => key === "app.tagline")
  assert.deepEqual(row, ["app.tagline", tagline])
})

test("the tagline marks the word in Japanese, so the sidebar can give it lang", () => {
  assert.equal(tagline, "<ja>辿る</ja>, to trace a path to its end")
})

test("the tagline uses no em dash and no middle dot", () => {
  assert.doesNotMatch(String(tagline), /[—·]/)
})

test("the node name of the top bar is the line of the words table of the shell", () => {
  const row = wordsTable(FEATURE).find(([key]) => key === "shell.node")
  assert.deepEqual(row, ["shell.node", english("shell.node")])
  assert.equal(english("shell.node"), "Node {{node}}")
})

test("the old line of the node under the tagline is gone", () => {
  assert.equal(english("app.node"), undefined)
  assert.equal(
    wordsTable(FEATURE).some(([key]) => key === "app.node"),
    false,
  )
})
