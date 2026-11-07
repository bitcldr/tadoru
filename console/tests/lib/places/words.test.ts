// Holds the words of the search box to the table "Words on the screen" of
// docs/01-foundation/09-search.md.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { english, ROOT, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/01-foundation/09-search.md"

test("each key of the table has the text of the table", () => {
  const rows = wordsTable(FEATURE)
  assert.ok(rows.length >= 9, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// The feature file cannot write the Command sign (04-doc-style.md, rule 1).
test("the keys of the shortcut on a Mac are the Command sign and K", () => {
  assert.equal(english("searchBox.keysMac"), "⌘K")
})

// A table cell cannot hold a text that ends in a space.
test("the screen reader hears a comma between the parts of a trail", () => {
  assert.equal(english("searchBox.trailSeparator"), ", ")
})

// The two keys that the table cannot hold, which the tests above check.
const OUTSIDE_TABLE = ["searchBox.keysMac", "searchBox.trailSeparator"]

test("each key of searchBox is in the table, or is one of the two outside it", () => {
  const keys = new Set(wordsTable(FEATURE).map(([key]) => key))
  const words = english("searchBox") as Record<string, unknown>
  for (const name of Object.keys(words)) {
    const key = `searchBox.${name}`
    assert.ok(keys.has(key) || OUTSIDE_TABLE.includes(key), key)
  }
})

test("the box uses the keys of the table", () => {
  const source = readFileSync(join(ROOT, "components/shell/search-box.tsx"), "utf8")
  for (const key of [
    "button",
    "title",
    "placeholder",
    "close",
    "escape",
    "escapeHint",
    "trailSeparator",
    "zonesReading",
    "zonesFailed",
  ]) {
    assert.ok(source.includes(`t("searchBox.${key}"`), key)
  }
  // noneKey of lib/places/match.ts picks the line of no result, and enterKey
  // the words of the footer.
  const match = readFileSync(join(ROOT, "lib/places/match.ts"), "utf8")
  for (const key of ["none", "noneWithoutZones", "openPage", "openTab", "openSetting", "openZone"]) {
    assert.ok(match.includes(`"searchBox.${key}"`), key)
  }
  // The names of the groups are the values of PlaceGroup.
  assert.ok(source.includes("t(`searchBox.${group.value}`)"))
})
