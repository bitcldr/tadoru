// Holds the help link of the sidebar to its address, and its words to the
// table "Words on the screen" of docs/01-foundation/01-shell.md.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import { english, wordsTable } from "../helpers.ts"

const FEATURE = "docs/01-foundation/01-shell.md"

test("the help link opens HELP_URL in a new tab, with no opener and no referrer", () => {
  const source = readFileSync(new URL("../../components/shell/help-link.tsx", import.meta.url), "utf8")
  assert.match(source, /href=\{HELP_URL\}/)
  assert.match(source, /target="_blank"/)
  assert.match(source, /rel="noopener noreferrer"/)
})

test("the words of the help link are the lines of the words table of the shell", () => {
  const rows = new Map(wordsTable(FEATURE))
  for (const key of ["shell.help", "shell.newTab"]) {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    assert.equal(rows.get(key), text, key)
  }
})
