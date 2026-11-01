// 07-server-state.md, "A page opened again, and drafts". A new answer of the query of a settings
// file lands under the draft of the form.
import assert from "node:assert/strict"
import { test } from "node:test"

import { takeRead } from "../../../features/settings/reads.ts"
import { type Conflict, pickValue } from "../../../lib/drafts/conflicts.ts"
import { type Draft, editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import { fieldsOf } from "../../../lib/drafts/fields.ts"
import { serverTag } from "../../helpers.ts"

const FIELDS = fieldsOf("server")
const BASE = { max_retries: 2, cache_bytes: 1024, forwarders: ["1.1.1.1"] }

test("the first read gives a draft of its answer and its tag, with no notice", () => {
  const next = takeRead("server", { draft: null, conflicts: [] }, { settings: BASE, etag: serverTag(41) }, FIELDS)
  assert.deepEqual(next.draft, newDraft(BASE, serverTag(41)))
  assert.deepEqual(next.conflicts, [])
  assert.deepEqual(next.notices, [])
})

// A rollback, a poll or "Read again" while the form holds an edit.
test("a new read under a draft with an edit keeps the edit, and takes the base and the tag of the read together", () => {
  const mine = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  const theirs = { ...BASE, cache_bytes: 2048 }
  const next = takeRead("server", { draft: mine, conflicts: [] }, { settings: theirs, etag: serverTag(42) }, FIELDS)
  assert.deepEqual(next.draft.edits, { max_retries: "4" })
  assert.equal(next.draft.base.cache_bytes, 2048)
  assert.equal(next.draft.etag, serverTag(42))
  assert.equal(next.draft.revision, 42)
  assert.deepEqual(next.merged, [])
  assert.deepEqual(next.notices, [{ kind: "info", phrase: { key: "settings.merged", values: { revision: 42 } } }])
})

test("a new read that changed an edited setting gives a conflict that keeps the input of the user", () => {
  const mine = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  const theirs = { ...BASE, max_retries: 6 }
  const next = takeRead("server", { draft: mine, conflicts: [] }, { settings: theirs, etag: serverTag(42) }, FIELDS)
  assert.equal(next.draft.base.max_retries, 6)
  assert.equal(next.draft.etag, serverTag(42))
  assert.deepEqual(next.merged, ["max_retries"])
  assert.deepEqual(next.conflicts, [{ key: "max_retries", mine: "4", revision: 42, pick: null }])
})

test("a new read under a draft with no edit drops the old conflicts and gives the new base", () => {
  const plain: Draft = newDraft(BASE, serverTag(41))
  const old: Conflict[] = [{ key: "max_retries", mine: "4", revision: 41, pick: "theirs" }]
  const next = takeRead("server", { draft: plain, conflicts: old }, { settings: BASE, etag: serverTag(43) }, FIELDS)
  assert.deepEqual(next.draft, newDraft(BASE, serverTag(43)))
  assert.deepEqual(next.conflicts, [])
  assert.deepEqual(next.notices, [])
})

// The hook lands each answer once, by its dataUpdatedAt. The same answer again keeps the conflicts
// and their picks, but merges nothing, so a second landing would clear the merged keys of the form.
test("the same answer twice keeps the conflicts and their picks, and the second merges nothing", () => {
  const mine = editDraft(newDraft(BASE, serverTag(41)), "max_retries", "4")
  const answer = { settings: { ...BASE, max_retries: 6 }, etag: serverTag(42) }
  const first = takeRead("server", { draft: mine, conflicts: [] }, answer, FIELDS)
  assert.deepEqual(first.merged, ["max_retries"])
  const picked = pickValue(first.draft, first.conflicts, "max_retries", "mine")
  const again = takeRead("server", picked, answer, FIELDS)
  assert.deepEqual(again.conflicts, picked.conflicts)
  assert.deepEqual(again.draft.edits, { max_retries: "4" })
  assert.deepEqual(again.merged, [])
  assert.deepEqual(again.notices, [])
})
