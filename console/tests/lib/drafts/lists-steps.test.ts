// listsStep of lib/drafts/lists-steps.ts: each step of a draft of lists, as useListsEdit runs it
// with useReducer. The rules under each step have their own tests in lists-draft.test.ts. These
// tests hold the keys that the steps make, the check that the review shows, whether the review is
// open, and what each step leaves alone.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { CheckedChange } from "../../../lib/api/settings.ts"
import type { Entry } from "../../../lib/drafts/list-changes.ts"
import {
  type ListSpec,
  rowsOf,
  startListsCheck,
  startListsSave,
  waitingLists,
} from "../../../lib/drafts/lists-draft.ts"
import {
  initialEdit,
  type ListsAction,
  type ListsEdit,
  listsStep,
  nextLists,
  saveDone,
} from "../../../lib/drafts/lists-steps.ts"
import { mergeNotice } from "../../../lib/drafts/merge.ts"

const SOURCE: ListSpec = { name: "source", nameOf: (entry) => String(entry.id ?? ""), moves: true, id: "id" }
const TAG = '"41.0123456789abcdef0123456789abcdef"'
const TAG2 = '"42.0123456789abcdef0123456789abcdef"'
const A = { id: "a", url: "https://a.example/l", path: null }
const B = { id: "b", url: "https://b.example/l", path: null }
const C = { id: "c", path: "lists/c.txt", url: null }
const INVALID: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }
const ones = (bytes: Uint8Array): Uint8Array => bytes.fill(1)

const START = initialEdit([SOURCE], "blocking", "source")
const read = (entries: Entry[], etag = TAG): ListsAction => ({ kind: "read", lists: { source: entries }, etag })
const keysOf = (edit: ListsEdit) => rowsOf(edit.draft, "source").map((row) => row.key)
const marks = (edit: ListsEdit) => rowsOf(edit.draft, "source").map((row) => [row.entry.id, row.mark])

// The draft after its first read of A and B.
const loaded = (): ListsEdit => nextLists(START, read([A, B]))

// The draft with A removed, the save that it starts, and the review open.
function saving(): { edit: ListsEdit; start: NonNullable<ReturnType<typeof startListsSave>> } {
  const edit = { ...nextLists(loaded(), { kind: "remove", list: "source", key: "source-1" }), reviewing: true }
  const start = startListsSave(edit.draft, ones)
  assert.ok(start)
  return { edit, start }
}

test("the first state holds an empty draft, no key, no check and a closed review", () => {
  assert.equal(START.draft.loaded, false)
  assert.equal(START.made, 0)
  assert.equal(START.check, null)
  assert.equal(START.reviewing, false)
})

test("a read gives each entry a new key of the prefix, and counts the keys it made", () => {
  const step = listsStep(START, read([A, B]))
  assert.deepEqual(keysOf(step.edit), ["source-1", "source-2"])
  assert.equal(step.edit.made, 2)
  assert.equal(step.edit.draft.etag, TAG)
  assert.deepEqual(step.notices, [])
  // The same entries again keep their keys, and make none.
  assert.deepEqual(keysOf(nextLists(step.edit, read([A, B], TAG2))), ["source-1", "source-2"])
  assert.equal(nextLists(step.edit, read([A, B], TAG2)).made, 2)
})

test("a read of a new revision under an edit keeps the edit, and gives the notice of the merge", () => {
  const added = nextLists(loaded(), { kind: "add", list: "source", entry: C })
  const step = listsStep(added, read([A, B], TAG2))
  assert.deepEqual(marks(step.edit), [
    ["a", null],
    ["b", null],
    ["c", "new"],
  ])
  assert.deepEqual(step.notices, [mergeNotice(42, 0)])
})

test("an add takes the next key, and the keys of a later read never meet it", () => {
  const added = nextLists(loaded(), { kind: "add", list: "source", entry: C })
  assert.deepEqual(keysOf(added), ["source-1", "source-2", "source-3"])
  assert.equal(added.made, 3)
  const theirs = nextLists(nextLists(START, read([A])), read([B, C]))
  assert.deepEqual(keysOf(theirs), ["source-2", "source-3"])
})

test("an edit, a move, a removal and its Undo change the draft and make no key", () => {
  const edit = loaded()
  const changed = nextLists(edit, {
    kind: "edit",
    list: "source",
    key: "source-1",
    entry: { ...A, url: "https://a.example/2" },
  })
  assert.deepEqual(marks(changed)[0], ["a", "changed"])
  const moved = nextLists(edit, { kind: "move", list: "source", key: "source-2", step: -1 })
  assert.deepEqual(keysOf(moved), ["source-2", "source-1"])
  const removed = nextLists(edit, { kind: "remove", list: "source", key: "source-1" })
  assert.deepEqual(marks(removed)[0], ["a", "removed"])
  assert.deepEqual(marks(nextLists(removed, { kind: "undo", list: "source", key: "source-1" }))[0], ["a", null])
  for (const after of [changed, moved, removed]) assert.equal(after.made, 2)
})

test("a step that changes nothing gives the same state", () => {
  const edit = loaded()
  assert.equal(nextLists(edit, { kind: "move", list: "source", key: "source-1", step: -1 }), edit)
  assert.equal(nextLists(edit, { kind: "undo", list: "source", key: "source-1" }), edit)
  assert.equal(nextLists(edit, { kind: "pick", list: "source", choice: "mine" }), edit)
  assert.equal(nextLists(edit, { kind: "end" }), edit)
})

test("a pick of the read that waits takes its keys and its tag, and Discard takes it too", () => {
  const removed = nextLists(loaded(), { kind: "remove", list: "source", key: "source-1" })
  const waits = nextLists(removed, read([A, B, C], TAG2))
  assert.deepEqual(waitingLists(waits.draft), ["source"])
  assert.equal(waits.draft.etag, TAG)
  const theirs = nextLists(waits, { kind: "pick", list: "source", choice: "theirs" })
  assert.deepEqual(waitingLists(theirs.draft), [])
  assert.equal(theirs.draft.etag, TAG2)
  assert.deepEqual(keysOf(theirs), ["source-4", "source-5", "source-6"])
  assert.equal(theirs.made, 6)
  const discarded = nextLists(waits, { kind: "discard" })
  assert.equal(discarded.draft.etag, TAG2)
  assert.deepEqual(marks(discarded), [
    ["a", null],
    ["b", null],
    ["c", null],
  ])
})

test("a check opens the review: with a start it shows the check that runs, and with none no check", () => {
  const { edit } = saving()
  const closed = { ...edit, reviewing: false }
  const start = startListsCheck(closed.draft, ones)
  assert.ok(start)
  const checking = nextLists(closed, { kind: "check", start })
  assert.equal(checking.draft, start.state)
  assert.deepEqual(checking.check, { check: { kind: "checking" }, key: null })
  assert.equal(checking.reviewing, true)
  const none = nextLists({ ...loaded(), check: checking.check }, { kind: "check", start: null })
  assert.equal(none.check, null)
  assert.equal(none.reviewing, true)
})

test("the answer of the check shows with the key of the entry that a refusal names, and a 404 shows none", () => {
  const { edit } = saving()
  const start = startListsCheck(edit.draft, ones)
  assert.ok(start)
  const checking = nextLists(edit, { kind: "check", start })
  const named: Result<CheckedChange> = { ok: false, problem: { ...INVALID, setting: "source[0].url" } }
  const refused = nextLists(checking, { kind: "checked", start, result: named })
  assert.equal(refused.check?.check.kind, "refused")
  assert.equal(refused.check?.key, "source-2")
  const absent: Result<CheckedChange> = { ok: false, problem: { type: "about:blank", title: "Not Found", status: 404 } }
  assert.equal(nextLists(checking, { kind: "checked", start, result: absent }).check, null)
})

test("a close ends the review, and a refusal of the check that names an entry becomes the refusal", () => {
  const { edit } = saving()
  const check = {
    check: { kind: "refused" as const, field: null, problem: INVALID, provisional: false },
    key: "source-2",
  }
  const closed = nextLists({ ...edit, check }, { kind: "close" })
  assert.equal(closed.check, null)
  assert.equal(closed.reviewing, false)
  assert.deepEqual(closed.draft.refusal, { problem: INVALID, key: "source-2" })
  assert.equal(nextLists(edit, { kind: "close" }).draft.refusal, null)
})

test("the end of the run drops the check and keeps the review open", () => {
  const { edit } = saving()
  const ended = nextLists({ ...edit, check: { check: { kind: "checking" }, key: null } }, { kind: "end" })
  assert.equal(ended.check, null)
  assert.equal(ended.reviewing, true)
})

test("a save puts its key on the draft", () => {
  const { edit, start } = saving()
  const after = nextLists(edit, { kind: "save", start })
  assert.equal(after.draft, start.state)
  assert.equal(after.draft.pending?.key, start.key)
})

test("a save that worked lands its lists, gives its toast and closes the review", () => {
  const { edit, start } = saving()
  const sent = nextLists(edit, { kind: "save", start })
  const step = listsStep(sent, {
    kind: "settle",
    start,
    outcome: { kind: "saved", revision: 42, stillStored: [], waits: [] },
  })
  assert.deepEqual(marks(step.edit), [["b", null]])
  assert.equal(step.edit.draft.revision, 42)
  assert.equal(step.edit.reviewing, false)
  assert.equal(step.notices[0]?.kind, "saved")
  assert.equal(saveDone(step.edit.draft), true)
})

test("a refused save, a newer revision and no answer keep the review open", () => {
  const { edit, start } = saving()
  const sent = nextLists(edit, { kind: "save", start })
  const outcomes = [
    { kind: "refused", problem: INVALID, replay: false },
    { kind: "conflict", problem: { ...INVALID, status: 409 } },
    { kind: "unknown", problem: INVALID },
  ] as const
  for (const outcome of outcomes) {
    const after = nextLists(sent, { kind: "settle", start, outcome })
    assert.equal(after.reviewing, true, outcome.kind)
    assert.equal(saveDone(after.draft), false, outcome.kind)
  }
  // A save that fails never opens a review that was closed.
  const closed = nextLists({ ...sent, reviewing: false }, { kind: "settle", start, outcome: outcomes[0] })
  assert.equal(closed.reviewing, false)
})

test("an aborted save changes nothing", () => {
  const { edit, start } = saving()
  const sent = nextLists(edit, { kind: "save", start })
  assert.equal(nextLists(sent, { kind: "settle", start, outcome: { kind: "aborted" } }), sent)
})

// The hook runs each step on its ref and in React. The two agree only where the same steps from the
// same state give the same state, with the same keys.
test("the same steps from the same state give the same state", () => {
  const steps: ListsAction[] = [
    read([A, B]),
    { kind: "add", list: "source", entry: C },
    { kind: "remove", list: "source", key: "source-1" },
    read([B, C], TAG2),
    { kind: "pick", list: "source", choice: "mine" },
  ]
  const run = () => steps.reduce(nextLists, START)
  assert.deepEqual(run(), run())
})
