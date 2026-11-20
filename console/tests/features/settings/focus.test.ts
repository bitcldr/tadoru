// The setting that takes the focus in a settings form: a new refusal moves to its field, and a
// new merge to its first setting in conflict (docs/04-server/01-forms.md).
import assert from "node:assert/strict"
import { test } from "node:test"

import { type FocusAsk, focusTarget } from "../../../features/settings/focus.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { Refusal } from "../../../lib/drafts/outcome.ts"

const PROBLEM: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }
const refused = (field: string | null): Refusal => ({ field, problem: PROBLEM })
const NONE: FocusAsk = { refusal: null, merged: [] }

test("a new refusal moves the focus to its field", () => {
  assert.equal(focusTarget({ refusal: refused("cache.max_entries"), merged: [] }, NONE), "cache.max_entries")
})

test("a new merge moves the focus to its first setting in conflict", () => {
  assert.equal(focusTarget({ refusal: null, merged: ["listen", "cache.max_entries"] }, NONE), "listen")
})

test("a refusal with no field of the form moves no focus to a field", () => {
  assert.equal(focusTarget({ refusal: refused(null), merged: [] }, NONE), null)
})

test("a refusal or a merge that took the focus asks no more, so a later move to another tab stays", () => {
  const refusal: FocusAsk = { refusal: refused("listen"), merged: [] }
  assert.equal(focusTarget(refusal, refusal), null)
  // A new render gives a new object, with the same refusal and the same keys of the merge.
  assert.equal(focusTarget({ ...refusal }, refusal), null)
  const merge: FocusAsk = { refusal: null, merged: ["listen"] }
  assert.equal(focusTarget({ ...merge }, merge), null)
})

test("a read with no conflict under an old refusal moves nothing", () => {
  const served: FocusAsk = { refusal: refused("listen"), merged: [] }
  assert.equal(focusTarget({ refusal: served.refusal, merged: [] }, served), null)
})

test("a new merge under an old refusal moves to the setting in conflict", () => {
  const served: FocusAsk = { refusal: refused("listen"), merged: [] }
  assert.equal(focusTarget({ refusal: served.refusal, merged: ["cache.max_entries"] }, served), "cache.max_entries")
})

test("a new refusal under an old merge moves to the refused field", () => {
  const served: FocusAsk = { refusal: null, merged: ["listen"] }
  assert.equal(
    focusTarget({ refusal: refused("cache.max_entries"), merged: served.merged }, served),
    "cache.max_entries",
  )
})

test("a refusal and a merge that come together give the merge", () => {
  assert.equal(focusTarget({ refusal: refused("listen"), merged: ["cache.max_entries"] }, NONE), "cache.max_entries")
})
