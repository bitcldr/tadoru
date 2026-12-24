// The tag of a draft over the reads of a zone, and what each list of a review adds and removes.
import assert from "node:assert/strict"
import { test } from "node:test"

import { afterConflict, afterRead, newDraftTag } from "../../../features/zones/draft-tag.ts"
import { listDiff } from "../../../features/zones/list-diff.ts"

const tag = (revision: number) => `"${revision}.${"a".repeat(32)}"`

test("a read with no clash gives its tag, and one with a clash keeps the older tag from then on", () => {
  const fresh = afterRead(newDraftTag(tag(7)), tag(8), false)
  assert.equal(fresh.tag, tag(8))
  const held = afterRead(fresh, tag(9), true)
  assert.equal(held.tag, tag(8))
  assert.equal(afterRead(held, tag(10), false).tag, tag(8))
})

test("a 409 gives the tag of each read up to its revision, before and after it", () => {
  const held = afterRead(newDraftTag(tag(7)), tag(8), true)
  assert.equal(afterConflict(held, 8).tag, tag(8))
  const told = afterConflict(newDraftTag(tag(7)), 9)
  assert.equal(told.tag, tag(7))
  const older = afterRead(told, tag(8), true)
  assert.equal(older.tag, tag(8))
  const named = afterRead(older, tag(9), true)
  assert.equal(named.tag, tag(9))
  assert.equal(afterRead(named, tag(10), true).tag, tag(9))
})

test("a read past the revision of the 409 keeps the older tag", () => {
  assert.equal(afterRead(afterConflict(newDraftTag(tag(7)), 8), tag(9), true).tag, tag(7))
  assert.equal(afterConflict(afterRead(newDraftTag(tag(7)), tag(9), true), 8).tag, tag(7))
})

test("a 409 with no revision speaks of one read", () => {
  const next = afterRead(afterConflict(newDraftTag(tag(7)), null), tag(8), true)
  assert.equal(next.tag, tag(8))
  assert.equal(afterRead(next, tag(9), true).tag, tag(8))
})

test("listDiff gives each entry that the new list has more, and each one that it has less", () => {
  assert.deepEqual(listDiff(["a", "b", "b"], ["b", "c", "a"]), { added: ["c"], removed: ["b"] })
  assert.deepEqual(listDiff([{ from: ["a"] }], [{ from: ["a"] }, { from: ["b"] }]), {
    added: [{ from: ["b"] }],
    removed: [],
  })
})
