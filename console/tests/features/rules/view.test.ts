import assert from "node:assert/strict"
import { test } from "node:test"

import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import { initialLists, withListsRead } from "../../../lib/drafts/lists-draft.ts"
import { emptyPhrase, RULE_LISTS, RULE_TABS, ruleTab, totalsOf } from "../../../features/rules/view.ts"

test("the three lists are block, allow and regex, none of them moves, and each names its entries", () => {
  assert.deepEqual(
    RULE_LISTS.map((spec) => [spec.name, spec.moves, spec.id]),
    [
      ["block", false, undefined],
      ["allow", false, undefined],
      ["regex", false, undefined],
    ],
  )
  assert.equal(RULE_LISTS[0]?.nameOf({ name: "ads.example.com" }), "ads.example.com")
  assert.equal(RULE_LISTS[2]?.nameOf({ pattern: "^ad\\." }), "^ad\\.")
})

test("the tabs follow the lists, and ?tab= gives a tab or the first one", () => {
  assert.deepEqual(
    RULE_TABS.map((tab) => [tab.id, tab.label]),
    [
      ["block", "rules.tab.block"],
      ["allow", "rules.tab.allow"],
      ["regex", "rules.tab.regex"],
    ],
  )
  assert.equal(ruleTab("regex"), "regex")
  assert.equal(ruleTab("allow"), "allow")
  assert.equal(ruleTab(null), "block")
  assert.equal(ruleTab("source"), "block")
})

test("the totals count the entries of the draft of each list", () => {
  const read = { block: [{ name: "a.example" }, { name: "b.example" }], allow: [{ name: "c.example" }], regex: [] }
  const state = withListsRead(initialLists(RULE_LISTS, "blocking"), read, '"7.0123"', keyMaker("k")).state
  assert.deepEqual(totalsOf(state), [
    { key: "rules.totalBlock", values: { count: 2 } },
    { key: "rules.totalAllow", values: { count: 1 } },
    { key: "rules.totalRegex", values: { count: 0 } },
  ])
})

test("an empty list says what goes there, and a filter with no row names the text", () => {
  assert.deepEqual(emptyPhrase("block", ""), { key: "rules.emptyBlock", values: {} })
  assert.deepEqual(emptyPhrase("allow", " "), { key: "rules.emptyAllow", values: {} })
  assert.deepEqual(emptyPhrase("regex", ""), { key: "rules.emptyRegex", values: {} })
  assert.deepEqual(emptyPhrase("block", " ads "), { key: "rules.noMatch", values: { text: "ads" } })
})
