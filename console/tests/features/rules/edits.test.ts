import assert from "node:assert/strict"
import { test } from "node:test"

import {
  listOfKey,
  otherNames,
  removedNames,
  ruleDone,
  reviewGroups,
  ruleTabMarks,
  takenNames,
} from "../../../features/rules/edits.ts"
import { RULE_LISTS, totalsOf } from "../../../features/rules/view.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  editEntry,
  initialLists,
  type ListsState,
  removeEntry,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"

const TAG = '"7.0123456789abcdef0123456789abcdef"'
const TAG2 = '"8.0123456789abcdef0123456789abcdef"'
const READ = {
  block: [{ name: "ads.example.com" }, { name: "tracker.example.net", note: "the tv" }],
  allow: [{ name: "clicks.example.com" }],
  regex: [{ pattern: "^ad\\." }],
}

// Keys: block k-1 and k-2, allow k-3, regex k-4.
function read(): ListsState {
  return withListsRead(initialLists(RULE_LISTS, "blocking"), READ, TAG, keyMaker("k")).state
}

test("the names that a dialog cannot take hold the removed names of its list, and leave out the one that it edits", () => {
  const state = removeEntry(read(), "block", "k-1")
  assert.deepEqual(takenNames(state, "block", null), ["ads.example.com", "tracker.example.net"])
  assert.deepEqual(takenNames(state, "block", "k-2"), ["ads.example.com"])
  assert.deepEqual(takenNames(state, "allow", null), ["clicks.example.com"])
})

test("the other list of a name is the list of the draft, with no removed name", () => {
  const state = removeEntry(read(), "allow", "k-3")
  assert.deepEqual(otherNames(read(), "block"), ["clicks.example.com"])
  assert.deepEqual(otherNames(read(), "allow"), ["ads.example.com", "tracker.example.net"])
  assert.deepEqual(otherNames(state, "block"), [])
})

test("an added name changes the totals", () => {
  const state = addEntry(read(), "allow", { name: "cdn.example.org" }, keyMaker("new"))
  assert.deepEqual(
    totalsOf(state).map((total) => total.values.count),
    [2, 2, 1],
  )
})

test("the review groups the changes by list, in the order of the tabs, and leaves out a list with none", () => {
  let state = addEntry(read(), "allow", { name: "cdn.example.org" }, keyMaker("new"))
  state = editEntry(state, "block", "k-2", { name: "tracker.example.net" })
  assert.deepEqual(
    reviewGroups(state).map((group) => [group.list, group.title, group.changes.map((line) => line.kind)]),
    [
      ["block", "rules.tab.block", ["change"]],
      ["allow", "rules.tab.allow", ["add"]],
    ],
  )
  assert.deepEqual(reviewGroups(read()), [])
})

test("a key names its list, and a key of no list gives null", () => {
  const state = addEntry(read(), "allow", { name: "cdn.example.org" }, keyMaker("new"))
  assert.equal(listOfKey(state, "k-2"), "block")
  assert.equal(listOfKey(state, "new-1"), "allow")
  assert.equal(listOfKey(removeEntry(state, "block", "k-1"), "k-1"), "block")
  assert.equal(listOfKey(state, "none"), null)
})

test("a tab shows an error first, then a conflict, then a change", () => {
  let state = removeEntry(read(), "block", "k-1")
  state = addEntry(state, "allow", { name: "cdn.example.org" }, keyMaker("new"))
  assert.deepEqual(ruleTabMarks(state), { block: "changed", allow: "changed" })
  const conflict = withListsRead(state, { ...READ, block: [{ name: "other.example" }] }, TAG2, keyMaker("x")).state
  assert.deepEqual(ruleTabMarks(conflict), { block: "conflict", allow: "changed" })
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  assert.deepEqual(ruleTabMarks({ ...conflict, refusal: { problem, key: "k-2" } }), {
    block: "error",
    allow: "changed",
  })
  assert.deepEqual(ruleTabMarks({ ...state, refusal: { problem, key: null } }), { block: "changed", allow: "changed" })
})

test("the removed names of a list are the struck-out rows", () => {
  const state = removeEntry(read(), "block", "k-1")
  assert.deepEqual(removedNames(state, "block"), ["ads.example.com"])
  assert.deepEqual(removedNames(state, "allow"), [])
})

test("Done adds or edits only in the open form of its kind", () => {
  assert.deepEqual(ruleDone({ list: "block", key: "new" }, "name"), { kind: "add", list: "block" })
  assert.deepEqual(ruleDone({ list: "allow", key: "k2" }, "name"), { kind: "edit", list: "allow", key: "k2" })
  assert.deepEqual(ruleDone({ list: "regex", key: "new" }, "pattern"), { kind: "add", list: "regex" })
  // A drawer that slides out has no open form, and its Done does nothing.
  assert.equal(ruleDone(null, "name"), null)
  assert.equal(ruleDone(null, "pattern"), null)
  // The form of a name slides out while the form of a pattern opens.
  assert.equal(ruleDone({ list: "regex", key: "new" }, "name"), null)
  assert.equal(ruleDone({ list: "block", key: "k1" }, "pattern"), null)
})
