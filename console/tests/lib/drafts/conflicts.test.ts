import assert from "node:assert/strict"
import { test } from "node:test"

import {
  type Conflict,
  conflictsAfterRead,
  editConflict,
  mineShown,
  pickFirstPhrase,
  pickValue,
  waiting,
} from "../../../lib/drafts/conflicts.ts"
import { type Draft, newDraft } from "../../../lib/drafts/draft.ts"
import { FIELDS, type Field } from "../../../lib/drafts/fields.ts"
import { afterRead } from "../../../lib/drafts/form.ts"
import { serverTag } from "../../helpers.ts"

const BASE = { max_retries: 2, cache_bytes: 1024, forwarders: ["1.1.1.1"] }

// The draft after a merge on top of revision 43: max_retries and
// forwarders are in conflict, and cache_bytes is a kept edit.
function merged(): { draft: Draft; conflicts: Conflict[] } {
  const start: Draft = {
    ...newDraft(BASE, serverTag(42)),
    edits: { max_retries: "4", cache_bytes: "2048", forwarders: "8.8.8.8" },
  }
  const next = afterRead(start, { ...BASE, max_retries: 6, forwarders: ["9.9.9.9"] }, serverTag(43))
  return { draft: next.draft, conflicts: conflictsAfterRead([], next.conflicts, next.draft) }
}

test("each conflict of a merge keeps the value of the user and waits for a pick", () => {
  const { conflicts } = merged()
  assert.deepEqual(conflicts, [
    { key: "forwarders", mine: "8.8.8.8", revision: 43, pick: null },
    { key: "max_retries", mine: "4", revision: 43, pick: null },
  ])
  assert.deepEqual(waiting(conflicts), ["forwarders", "max_retries"])
})

test("the pick of the value of the user keeps the edit", () => {
  const { draft, conflicts } = merged()
  const next = pickValue(draft, conflicts, "max_retries", "mine")
  assert.equal(next.draft.edits.max_retries, "4")
  assert.equal(next.conflicts[1]?.pick, "mine")
  assert.deepEqual(waiting(next.conflicts), ["forwarders"])
})

test("the pick of the value of the revision removes the edit, and a pick back puts it again", () => {
  const { draft, conflicts } = merged()
  const theirs = pickValue(draft, conflicts, "max_retries", "theirs")
  assert.equal(Object.hasOwn(theirs.draft.edits, "max_retries"), false)
  assert.equal(theirs.draft.edits.cache_bytes, "2048")
  assert.equal(theirs.conflicts[1]?.pick, "theirs")
  const back = pickValue(theirs.draft, theirs.conflicts, "max_retries", "mine")
  assert.equal(back.draft.edits.max_retries, "4")
})

test("the pick of the revision for the last edit drops the pending save", () => {
  const start: Draft = {
    ...newDraft({ ...BASE, max_retries: 6 }, serverTag(43)),
    edits: { max_retries: "4" },
    pending: { key: "k1", body: { max_retries: 4 } },
  }
  const conflicts: Conflict[] = [{ key: "max_retries", mine: "4", revision: 43, pick: null }]
  const next = pickValue(start, conflicts, "max_retries", "theirs")
  assert.deepEqual(next.draft.edits, {})
  assert.equal(next.draft.pending, null)
  // With another edit left, the pending save stays.
  const two = { ...start, edits: { max_retries: "4", cache_bytes: "2048" } }
  assert.deepEqual(pickValue(two, conflicts, "max_retries", "theirs").draft.pending, start.pending)
})

test("a pick of a setting that is not in conflict changes nothing", () => {
  const { draft, conflicts } = merged()
  const next = pickValue(draft, conflicts, "cache_bytes", "theirs")
  assert.equal(next.draft, draft)
  assert.equal(next.conflicts, conflicts)
})

test("an edit of a field in conflict is the value of the user, and counts as a pick", () => {
  const { conflicts } = merged()
  const next = editConflict(conflicts, "max_retries", "5")
  assert.deepEqual(next[1], { key: "max_retries", mine: "5", revision: 43, pick: "mine" })
  assert.equal(editConflict(conflicts, "cache_bytes", "1"), conflicts)
})

test("a read of the same revision keeps each conflict and its pick", () => {
  const { draft, conflicts } = merged()
  const picked = pickValue(draft, conflicts, "max_retries", "theirs")
  const again = afterRead(picked.draft, { ...BASE, max_retries: 6, forwarders: ["9.9.9.9"] }, serverTag(43))
  assert.deepEqual(again.conflicts, [])
  const kept = conflictsAfterRead(picked.conflicts, again.conflicts, again.draft)
  assert.deepEqual(kept, picked.conflicts)
  assert.deepEqual(waiting(kept), ["forwarders"])
})

test("a newer read gives new conflicts, and drops an old one whose edit went", () => {
  const { draft, conflicts } = merged()
  // Revision 44 sets forwarders to the value of the user, so that edit goes.
  const next = afterRead(draft, { ...BASE, max_retries: 7, forwarders: ["8.8.8.8"] }, serverTag(44))
  const after = conflictsAfterRead(conflicts, next.conflicts, next.draft)
  assert.deepEqual(after, [{ key: "max_retries", mine: "4", revision: 44, pick: null }])
})

test("a read that leaves no edit leaves no conflict", () => {
  const { draft, conflicts } = merged()
  let next = pickValue(draft, conflicts, "max_retries", "theirs")
  next = pickValue(next.draft, next.conflicts, "forwarders", "theirs")
  const plain = { ...next.draft, edits: {} }
  const read = afterRead(plain, { ...BASE, max_retries: 6, forwarders: ["9.9.9.9"] }, serverTag(43))
  assert.deepEqual(conflictsAfterRead(next.conflicts, read.conflicts, read.draft), [])
})

test("the save bar asks for a pick while a conflict waits", () => {
  assert.equal(pickFirstPhrase(0), null)
  assert.deepEqual(pickFirstPhrase(1), { key: "settings.pickFirst", values: { count: 1 } })
  assert.deepEqual(pickFirstPhrase(2), { key: "settings.pickFirst", values: { count: 2 } })
})

function fieldOf(key: string): Field {
  const found = FIELDS.find((entry) => entry.key === key)
  assert.ok(found, key)
  return found
}

// CA-A-004: "Your value" of an access input that does not parse shows its
// rows as typed, with ! before a deny entry, and never the JSON of the draft.
test("mineShown gives the value that the save sends, or the input as typed", () => {
  const list = fieldOf("allow_recursion")
  const typed = '[{"deny":false,"entry":"10.0.0.0/8"},{"deny":true,"entry":"!10.1.0.0/16"},{"deny":false,"entry":" "}]'
  assert.deepEqual(mineShown(list, typed), {
    value: typed,
    shape: {
      kind: "access",
      lines: [
        { key: "settings.access.line.allow", values: { entry: "10.0.0.0/8" } },
        { key: "settings.access.line.deny", values: { entry: "!10.1.0.0/16" } },
      ],
    },
  })
  // An allow row with a typed ! stays an allow line, with the entry as typed
  // (CA-A2-001).
  const allow = '[{"deny":false,"entry":"!10.1.0.0/16"}]'
  assert.deepEqual(mineShown(list, allow).shape, {
    kind: "access",
    lines: [{ key: "settings.access.line.allow", values: { entry: "!10.1.0.0/16" } }],
  })
  assert.deepEqual(mineShown(list, '[{"deny":true,"entry":" 10.1.0.0/16 "}]'), { value: ["!10.1.0.0/16"] })
  assert.deepEqual(mineShown(fieldOf("max_retries"), "12a"), { value: "12a" })
  assert.deepEqual(mineShown(fieldOf("max_retries"), "4"), { value: 4 })
  assert.deepEqual(mineShown(list, null), { value: null })
})
