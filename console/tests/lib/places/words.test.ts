// Holds the words of the search box to the table "Words on the screen" of the design page "Search"
// of the console. The tests read no page of the design, so the table is copied
// here. A change of the table changes the design page, this copy and common.json together.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../../helpers.ts"

// The rows of the table: a key of common.json and its English text.
const SEARCH_WORDS: readonly (readonly [string, string])[] = [
  ["searchBox.button", "Search"],
  ["searchBox.title", "Search the console"],
  ["searchBox.placeholder", "Search pages, settings and zones"],
  ["searchBox.pages", "Pages"],
  ["searchBox.settings", "Settings"],
  ["searchBox.zones", "Zones"],
  ["searchBox.zonesReading", "Reading the zones"],
  ["searchBox.zonesFailed", "The console could not read the zones. Open the search again to try again."],
  ["searchBox.none", 'No page, setting or zone matches "{{query}}".'],
  ["searchBox.noneWithoutZones", 'No page or setting matches "{{query}}".'],
  ["searchBox.close", "Close the search"],
  ["searchBox.keys", "Ctrl K"],
  ["searchBox.userMenu", "User menu"],
  ["searchBox.openPage", "Open the page"],
  ["searchBox.openTab", "Open the tab"],
  ["searchBox.openSetting", "Open the setting"],
  ["searchBox.openZone", "Open the zone"],
  ["searchBox.escape", "Esc"],
  ["searchBox.escapeHint", "to close"],
]

test("each key of the table has the text of the table", () => {
  for (const [key, text] of SEARCH_WORDS) {
    assert.equal(english(key), text, key)
  }
})

// The feature file cannot write the Command sign: the docs use no character
// that a keyboard cannot type.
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
  const keys = new Set(SEARCH_WORDS.map(([key]) => key))
  const words = english("searchBox") as Record<string, unknown>
  for (const name of Object.keys(words)) {
    const key = `searchBox.${name}`
    assert.ok(keys.has(key) || OUTSIDE_TABLE.includes(key), key)
  }
})
