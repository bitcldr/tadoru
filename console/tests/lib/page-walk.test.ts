// The walk of the pages of a list that the server gives newest first, with
// the cursor `before` (ADR-053).
import assert from "node:assert/strict"
import { test } from "node:test"

import { NEWEST, newerWalk, olderWalk } from "../../lib/page-walk.ts"

test("Older goes on with the before of the page that shows, and stops on the last page", () => {
  const one = olderWalk(NEWEST, "a")
  assert.deepEqual(one, ["a"])
  assert.deepEqual(olderWalk(["a"], "b"), ["a", "b"])
  assert.equal(olderWalk(["a"], null), null)
  assert.equal(olderWalk(NEWEST, null), null)
})

test("Newer takes the last page off, and stops on the newest page", () => {
  assert.deepEqual(newerWalk(["a", "b"]), ["a"])
  assert.deepEqual(newerWalk(["a"]), NEWEST)
  assert.equal(newerWalk(NEWEST), null)
})

test("a move never changes the walk that it starts from", () => {
  const walk = ["a", "b"]
  olderWalk(walk, "c")
  newerWalk(walk)
  assert.deepEqual(walk, ["a", "b"])
  assert.deepEqual(NEWEST, [])
})
