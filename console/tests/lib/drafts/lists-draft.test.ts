import assert from "node:assert/strict"
import { test } from "node:test"

import { checkLines } from "../../../lib/drafts/check.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  draftOf,
  afterCheckClosed,
  afterListsSave,
  changeCount,
  checkAfterRead,
  discardLists,
  editEntry,
  entryChanges,
  initialLists,
  type ListSpec,
  type ListsState,
  listsCheckOf,
  moveEntry,
  pickList,
  refusalAbove,
  removeEntry,
  rowsOf,
  startListsCheck,
  startListsSave,
  undoRemove,
  waitingLists,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"

// The sources of blocking.toml: a list that the user reorders, whose
// entries keep their id.
const SOURCE: ListSpec = { name: "source", nameOf: (entry) => String(entry.id ?? ""), moves: true, id: "id" }

const TAG = '"41.0123456789abcdef0123456789abcdef"'
const TAG2 = '"42.0123456789abcdef0123456789abcdef"'
const A = { id: "a", url: "https://a.example/l", path: null }
const B = { id: "b", url: "https://b.example/l", path: null }
const C = { id: "c", path: "lists/c.txt", url: null }
const random = (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(7)

function read(
  entries = [A, B, C],
  etag = TAG,
  state = initialLists([SOURCE], "blocking"),
  next = keyMaker("k"),
): ListsState {
  return withListsRead(state, { source: entries }, etag, next).state
}

function ids(state: ListsState): string[] {
  return draftOf(state, "source").list.map((item) => String(item.entry.id))
}

test("the first read gives a list with no change", () => {
  const state = read()
  assert.deepEqual(ids(state), ["a", "b", "c"])
  assert.equal(state.revision, 41)
  assert.deepEqual(entryChanges(state, "source"), [])
})

test("an add goes at the end, and an edit, a move and a removal each mark their row", () => {
  const next = keyMaker("new")
  let state = read()
  const [a, b, c] = draftOf(state, "source").list
  assert.ok(a && b && c)
  state = addEntry(state, "source", { id: "d", url: "https://d.example/l" }, next)
  state = editEntry(state, "source", b.key, { ...B, subtree: false })
  state = moveEntry(state, "source", c.key, -1)
  state = removeEntry(state, "source", a.key)
  assert.deepEqual(ids(state), ["c", "b", "d"])
  const marks = rowsOf(state, "source").map((row) => [row.entry.id, row.mark])
  assert.deepEqual(marks, [
    ["a", "removed"],
    ["c", "moved"],
    ["b", "changed"],
    ["d", "new"],
  ])
  assert.equal(entryChanges(state, "source").length, 4)
})

test("Undo puts a removed source back at its place", () => {
  let state = read()
  const b = draftOf(state, "source").list[1]
  assert.ok(b)
  state = removeEntry(state, "source", b.key)
  state = undoRemove(state, "source", b.key)
  assert.deepEqual(ids(state), ["a", "b", "c"])
  assert.deepEqual(entryChanges(state, "source"), [])
})

test("a removal of a source that the draft added drops it with no row", () => {
  let state = addEntry(read(), "source", { id: "d", url: "https://d.example/l" }, keyMaker("new"))
  const d = draftOf(state, "source").list[3]
  assert.ok(d)
  state = removeEntry(state, "source", d.key)
  assert.deepEqual(rowsOf(state, "source").length, 3)
  assert.deepEqual(entryChanges(state, "source"), [])
})

test("a move past either end does nothing", () => {
  const state = read()
  const a = draftOf(state, "source").list[0]
  const c = draftOf(state, "source").list[2]
  assert.ok(a && c)
  assert.deepEqual(ids(moveEntry(state, "source", a.key, -1)), ["a", "b", "c"])
  assert.deepEqual(ids(moveEntry(state, "source", c.key, 1)), ["a", "b", "c"])
})

test("the merge after a 409 with a base list that did not change keeps the review lines and gives no conflict", () => {
  let state = read()
  const c = draftOf(state, "source").list[2]
  assert.ok(c)
  state = moveEntry(state, "source", c.key, -1)
  const lines = entryChanges(state, "source")
  const after = withListsRead(state, { source: [A, B, C] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(entryChanges(after.state, "source"), lines)
  assert.equal(after.state.etag, TAG2)
})

test("a read of another list with no edit takes the new list", () => {
  const after = withListsRead(read(), { source: [A, C] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(ids(after.state), ["a", "c"])
  assert.deepEqual(entryChanges(after.state, "source"), [])
})

test("a read of another list over edits is a conflict, and Take the list of revision N takes the keys of the new read", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const after = withListsRead(state, { source: [A, B] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, true)
  assert.equal(draftOf(after.state, "source").theirs?.revision, 42)
  assert.equal(startListsSave(after.state, random), null, "a conflict waits for a pick")
  const theirs = pickList(after.state, "source", "theirs", keyMaker("pick"))
  assert.equal(draftOf(theirs, "source").theirs, null)
  assert.equal(theirs.etag, TAG2)
  assert.deepEqual(
    draftOf(theirs, "source").list.map((item) => item.key),
    ["pick-1", "pick-2"],
  )
  assert.deepEqual(entryChanges(theirs, "source"), [])
  const mine = pickList(after.state, "source", "mine", keyMaker("pick"))
  assert.equal(draftOf(mine, "source").theirs, null)
  assert.equal(mine.etag, TAG2)
  assert.deepEqual(ids(mine), ["b", "c"])
})

test("while a conflict waits, the rows, the count and the review keep the old base", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const rows = rowsOf(state, "source")
  const lines = entryChanges(state, "source")
  const after = withListsRead(state, { source: [A, B] }, TAG2, keyMaker("again")).state
  assert.deepEqual(rowsOf(after, "source"), rows)
  assert.deepEqual(entryChanges(after, "source"), lines)
  assert.equal(after.etag, TAG, "the save waits for a pick, with the tag of the old read")
})

test("Keep your list after an edit of a source that the other change did not touch gives one Change line", () => {
  let state = read([A, B])
  const b = draftOf(state, "source").list[1]
  assert.ok(b)
  state = editEntry(state, "source", b.key, { ...B, subtree: false })
  const D = { id: "d", url: "https://d.example/l" }
  const after = withListsRead(state, { source: [A, B, D] }, TAG2, keyMaker("again"))
  const mine = pickList(after.state, "source", "mine", keyMaker("pick"))
  assert.deepEqual(
    entryChanges(mine, "source").map((line) => [line.kind, line.name]),
    [
      ["change", "b"],
      ["remove", "d"],
    ],
  )
})

test("a read equal to the draft takes the read with the keys of the draft, and no conflict", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const keys = draftOf(state, "source").list.map((item) => item.key)
  const after = withListsRead(state, { source: [B, C] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(entryChanges(after.state, "source"), [])
  assert.deepEqual(
    draftOf(after.state, "source").list.map((item) => item.key),
    keys,
  )
})

test("a 409 of the save marks the draft stale, and the read after it gives the merge notice", () => {
  let state = read()
  const c = draftOf(state, "source").list[2]
  assert.ok(c)
  state = moveEntry(state, "source", c.key, -1)
  const start = startListsSave(state, random)
  assert.ok(start)
  const after = afterListsSave(start.state, start, {
    kind: "conflict",
    problem: { type: "/problems/stale-revision", title: "Moved", status: 409 },
  })
  assert.equal(after.state.stale, true)
  const merged = withListsRead(after.state, { source: [A, B, C] }, TAG2, keyMaker("again"))
  assert.deepEqual(merged.notices, [{ kind: "info", phrase: { key: "settings.merged", values: { revision: 42 } } }])
  assert.equal(merged.state.stale, true, "the review says it until the next save")
  const next = startListsSave(merged.state, random)
  assert.equal(next?.state.stale, false)
})

test("an edit clears the refusal, and so does a new check", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  const refused = afterListsSave(start.state, start, {
    kind: "refused",
    problem: { type: "/problems/invalid-configuration", title: "No", status: 422, setting: "url" },
    replay: false,
  }).state
  assert.ok(refused.refusal)
  assert.equal(undoRemove(refused, "source", a.key).refusal, null)
  assert.equal(startListsCheck(refused, random)?.state.refusal, null)
})

test("a 413 of the save shows above the table and keeps the review open", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  const problem = { type: "/problems/body-too-large", title: "Too large", status: 413 }
  const after = afterListsSave(start.state, start, { kind: "failed", problem })
  assert.deepEqual(after.state.refusal, { problem, key: null })
  assert.deepEqual(after.notices, [])
})

test("a closed review moves a check refusal that names an entry into the refusal of the page", () => {
  const state = read()
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  const check = { kind: "refused" as const, field: null, problem, provisional: false }
  assert.deepEqual(afterCheckClosed(state, { check, key: "k-2" }).refusal, { problem, key: "k-2" })
  assert.equal(afterCheckClosed(state, { check, key: null }).refusal, null)
  assert.equal(afterCheckClosed(state, null).refusal, null)
})

test("a save sends the whole list of sources alone, and the same body keeps its key", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  assert.deepEqual(start.body, { source: [B, C] })
  assert.equal(start.etag, TAG)
  const unknown = afterListsSave(start.state, start, {
    kind: "unknown",
    problem: { type: "/problems/network", title: "No answer", status: 0 },
  })
  assert.equal(unknown.state.unknown, true)
  const again = startListsSave(unknown.state, () => new Uint8Array(16).fill(9))
  assert.equal(again?.key, start.key)
})

test("no save starts with no change or with no tag", () => {
  assert.equal(startListsSave(read(), random), null)
  // An empty ETag is no tag.
  let state = read([A], "")
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  assert.equal(startListsSave(state, random), null)
})

test("a saved change reads again, and the read of the saved list shows no change", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  const saved = afterListsSave(start.state, start, { kind: "saved", revision: 42, stillStored: [] })
  assert.deepEqual(saved.notices, [
    { kind: "saved", phrase: { key: "settings.savedAs", values: { revision: 42 } }, revision: 42 },
  ])
  const after = withListsRead(saved.state, { source: [B, C] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(entryChanges(after.state, "source"), [])
})

test("a refusal at a place marks the entry of the sent list, and a member alone marks none", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  const placed = afterListsSave(start.state, start, {
    kind: "refused",
    problem: { ...problem, setting: "source[1].url" },
    replay: false,
  })
  assert.equal(placed.state.refusal?.key, draftOf(state, "source").list[1]?.key)
  const alone = afterListsSave(start.state, start, {
    kind: "refused",
    problem: { ...problem, setting: "url" },
    replay: false,
  })
  assert.equal(alone.state.refusal?.key, null)
})

test("a conflict of the save reads again, and Discard goes back to the read", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  const after = afterListsSave(start.state, start, {
    kind: "conflict",
    problem: { type: "/problems/stale-revision", title: "Moved", status: 409 },
  })
  assert.deepEqual(entryChanges(discardLists(after.state), "source"), [])
})

test("Keep your list after a conflict gives the entries of the new read the keys of equal entries of the draft", () => {
  let state = read([A, B])
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const D = { id: "d", url: "https://d.example/l" }
  const after = withListsRead(state, { source: [A, B, D] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, true)
  const mine = pickList(after.state, "source", "mine", keyMaker("pick"))
  assert.deepEqual(
    entryChanges(mine, "source").map((line) => [line.kind, line.name]),
    [
      ["remove", "a"],
      ["remove", "d"],
    ],
  )
})

test("a check of the sources sends the body and the key that the save then sends", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const check = startListsCheck(state, random)
  assert.ok(check)
  assert.deepEqual(check.body, { source: [B, C] })
  assert.equal(check.etag, TAG)
  const save = startListsSave(check.state, () => new Uint8Array(16).fill(9))
  assert.equal(save?.key, check.key)
})

test("a 404 or a 405 of the check gives no check line", () => {
  const state = removeEntry(read(), "source", draftOf(read(), "source").list[0]?.key ?? "")
  const check = startListsCheck(state, random)
  assert.ok(check)
  for (const status of [404, 405]) {
    const answer = listsCheckOf(check, { ok: false, problem: { type: "/problems/not-found", title: "No", status } })
    assert.equal(answer.check, null)
    assert.deepEqual(checkLines(answer.check, 1), [])
  }
})

test("a 422 of the check at source[1].url marks the review line of the second sent entry", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const check = startListsCheck(state, random)
  assert.ok(check)
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422, setting: "source[1].url" }
  const answer = listsCheckOf(check, { ok: false, problem })
  assert.equal(answer.check?.kind, "refused")
  assert.equal(answer.key, draftOf(state, "source").list[1]?.key)
  const alone = listsCheckOf(check, { ok: false, problem: { ...problem, setting: "url" } })
  assert.equal(alone.key, null)
  const accepted = listsCheckOf(check, {
    ok: true,
    data: { revision: 41, unchanged: false, results_owed: false, waits_for_restart: [], warnings: [] },
    etag: undefined,
  })
  assert.equal(accepted.check?.kind, "accepted")
})

test("a read with no edit, a read equal to the draft and Take the list clear the lines of the last save", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const start = startListsSave(state, random)
  assert.ok(start)
  const dirty = {
    ...afterListsSave(start.state, start, {
      kind: "unknown",
      problem: { type: "/problems/network", title: "No answer", status: 0 },
    }).state,
    stale: true,
    refusal: { problem: { type: "/problems/x", title: "No", status: 422 }, key: null },
    checked: { key: "c", body: { source: [] } },
  }
  const clean = (value: ListsState) => [value.pending, value.unknown, value.stale, value.refusal, value.checked]
  assert.deepEqual(clean(withListsRead(dirty, { source: [B, C] }, TAG2, keyMaker("x")).state), [
    null,
    false,
    false,
    null,
    null,
  ])
  assert.deepEqual(clean(withListsRead(discardLists(dirty), { source: [A] }, TAG2, keyMaker("x")).state), [
    null,
    false,
    false,
    null,
    null,
  ])
  const conflict = withListsRead(dirty, { source: [A] }, TAG2, keyMaker("x")).state
  assert.ok(draftOf(conflict, "source").theirs)
  assert.deepEqual(clean(pickList({ ...dirty, lists: conflict.lists }, "source", "theirs", keyMaker("y"))), [
    null,
    false,
    false,
    null,
    null,
  ])
})

test("a closed review and a new check clear the stale line", () => {
  const state = { ...removeEntry(read(), "source", "k-1"), stale: true }
  assert.equal(afterCheckClosed(state, null).stale, false)
  assert.equal(startListsCheck(state, random)?.state.stale, false)
})

test("a conflict goes when the draft has no edit left", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const conflict = withListsRead(state, { source: [A] }, TAG2, keyMaker("x")).state
  assert.ok(draftOf(conflict, "source").theirs)
  assert.equal(draftOf(undoRemove(conflict, "source", a.key), "source").theirs, null)
})

test("a second read during a conflict replaces the read that waits, and a read equal to the base ends the conflict", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  state = removeEntry(state, "source", a.key)
  const first = withListsRead(state, { source: [A] }, TAG2, keyMaker("x")).state
  const TAG3 = '"43.0123456789abcdef0123456789abcdef"'
  const second = withListsRead(first, { source: [A, C] }, TAG3, keyMaker("y")).state
  assert.equal(draftOf(second, "source").theirs?.revision, 43)
  assert.deepEqual(draftOf(second, "source").theirs?.list, [A, C])
  const back = withListsRead(second, { source: [A, B, C] }, TAG3, keyMaker("z"))
  assert.equal(back.conflict, false)
  assert.equal(draftOf(back.state, "source").theirs, null)
  assert.deepEqual(ids(back.state), ["b", "c"])
})

test("Keep your list after a removal and a new source of the same id gives one Change line", () => {
  let state = read([A, B])
  const b = draftOf(state, "source").list[1]
  assert.ok(b)
  state = removeEntry(state, "source", b.key)
  state = addEntry(state, "source", { id: "b", url: "https://b.example/other" }, keyMaker("new"))
  const D = { id: "d", url: "https://d.example/l" }
  const after = withListsRead(state, { source: [A, B, D] }, TAG2, keyMaker("again")).state
  const mine = pickList(after, "source", "mine", keyMaker("pick"))
  assert.deepEqual(
    entryChanges(mine, "source").map((line) => [line.kind, line.name]),
    [
      ["change", "b"],
      ["remove", "d"],
    ],
  )
})

test("a read checks again only while the review is open and the draft can save", () => {
  let state = read()
  const a = draftOf(state, "source").list[0]
  assert.ok(a)
  assert.equal(checkAfterRead(true, state), false, "no change to check")
  state = removeEntry(state, "source", a.key)
  assert.equal(checkAfterRead(true, state), true)
  assert.equal(checkAfterRead(false, state), false)
})

// Two lists that the console never reorders, as on the Rules page.
const BLOCK: ListSpec = { name: "block", nameOf: (entry) => String(entry.name ?? ""), moves: false }
const ALLOW: ListSpec = { name: "allow", nameOf: (entry) => String(entry.name ?? ""), moves: false }
const X = { name: "x.example" }
const Y = { name: "y.example" }
const Z = { name: "z.example" }

function readTwo(
  block = [X, Y],
  allow = [Z],
  etag = TAG,
  state = initialLists([BLOCK, ALLOW], "blocking"),
): ListsState {
  return withListsRead(state, { block, allow }, etag, keyMaker("k")).state
}

test("each list of two has its own entries and keys, and a save sends only the lists that changed", () => {
  let state = readTwo()
  assert.deepEqual(
    draftOf(state, "block").list.map((item) => item.key),
    ["k-1", "k-2"],
  )
  assert.deepEqual(
    draftOf(state, "allow").list.map((item) => item.key),
    ["k-3"],
  )
  state = addEntry(state, "allow", Y, keyMaker("new"))
  assert.deepEqual(entryChanges(state, "block"), [])
  assert.deepEqual(entryChanges(state, "allow"), [{ kind: "add", key: "new-1", name: "y.example" }])
  const start = startListsSave(state, random)
  assert.ok(start)
  assert.deepEqual(start.body, { allow: [Z, Y] })
  const both = startListsSave(removeEntry(state, "block", "k-1"), random)
  assert.deepEqual(both?.body, { block: [Y], allow: [Z, Y] })
})

test("a refusal at a place in the second list marks the entry of that list", () => {
  const state = removeEntry(addEntry(readTwo(), "allow", Y, keyMaker("new")), "block", "k-1")
  const start = startListsSave(state, random)
  assert.ok(start)
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  const placed = afterListsSave(start.state, start, {
    kind: "refused",
    problem: { ...problem, setting: "allow[1].name" },
    replay: false,
  })
  assert.equal(placed.state.refusal?.key, "new-1")
  const check = startListsCheck(state, random)
  assert.ok(check)
  const answer = listsCheckOf(check, { ok: false, problem: { ...problem, setting: "block[0].name" } })
  assert.equal(answer.key, "k-2")
})

test("refusalAbove gives a refusal that names no row of any list, and null for one under a row", () => {
  // k-1 and k-2 are the rows of block, and k-3 is the row of allow.
  const state = removeEntry(readTwo(), "block", "k-1")
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  const above = (key: string | null) => refusalAbove({ ...state, refusal: { problem, key } })
  assert.equal(refusalAbove(state), null)
  assert.deepEqual(above(null), { problem, key: null })
  assert.equal(above("k-2"), null, "a row of the first list shows it")
  assert.equal(above("k-3"), null, "a row of the second list shows it")
  assert.equal(above("k-1"), null, "a removed row shows it too")
  assert.deepEqual(above("gone"), { problem, key: "gone" }, "no row shows it, so it shows above")
})

test("a read of two lists that changed over an edit of one is a conflict of that list only", () => {
  let state = readTwo()
  state = removeEntry(state, "block", "k-1")
  const after = withListsRead(state, { block: [X], allow: [Z, Y] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, true)
  assert.deepEqual(waitingLists(after.state), ["block"])
  assert.deepEqual(draftOf(after.state, "allow").list, draftOf(after.state, "allow").base)
  assert.deepEqual(
    draftOf(after.state, "allow").list.map((item) => item.entry),
    [Z, Y],
  )
  assert.equal(after.state.etag, TAG, "the save waits for the pick, with the tag of the old read")
  assert.equal(startListsSave(after.state, random), null)
  assert.deepEqual(after.notices, [])
})

test("each list takes its own pick, and the tag of the new read comes with the last pick", () => {
  let state = readTwo()
  state = removeEntry(state, "block", "k-1")
  state = removeEntry(state, "allow", "k-3")
  const after = withListsRead(state, { block: [X], allow: [Z, X] }, TAG2, keyMaker("again")).state
  assert.deepEqual(waitingLists(after), ["block", "allow"])
  const one = pickList(after, "block", "mine", keyMaker("pick"))
  assert.deepEqual(waitingLists(one), ["allow"])
  assert.equal(one.etag, TAG)
  assert.deepEqual(
    entryChanges(one, "block").map((line) => [line.kind, line.name]),
    [
      ["add", "y.example"],
      ["remove", "x.example"],
    ],
  )
  const two = pickList(one, "allow", "theirs", keyMaker("pick"))
  assert.deepEqual(waitingLists(two), [])
  assert.equal(two.etag, TAG2)
  assert.equal(two.revision, 42)
  assert.deepEqual(entryChanges(two, "allow"), [])
  assert.deepEqual(startListsSave(two, random)?.body, { block: [Y] })
})

test("a read over an edit of one list with the other list changed gives the merge notice and no conflict", () => {
  const state = removeEntry(readTwo(), "block", "k-1")
  const after = withListsRead(state, { block: [X, Y], allow: [] }, TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.equal(after.state.etag, TAG2)
  assert.deepEqual(draftOf(after.state, "allow").list, [])
  assert.deepEqual(after.notices, [{ kind: "info", phrase: { key: "settings.merged", values: { revision: 42 } } }])
})

test("a conflict that ends with no pick takes the new read, and the last one brings its tag", () => {
  let state = readTwo()
  state = removeEntry(state, "block", "k-1")
  state = removeEntry(state, "allow", "k-3")
  const after = withListsRead(state, { block: [X], allow: [Z, X] }, TAG2, keyMaker("again")).state
  const one = pickList(after, "block", "mine", keyMaker("pick"))
  assert.equal(one.etag, TAG)
  const two = undoRemove(one, "allow", "k-3")
  assert.deepEqual(waitingLists(two), [])
  assert.equal(two.etag, TAG2)
  assert.equal(two.revision, 42)
  assert.deepEqual(
    draftOf(two, "allow").base.map((item) => [item.key, item.entry]),
    [
      ["k-3", Z],
      ["again-1", X],
    ],
  )
  assert.deepEqual(draftOf(two, "allow").list, draftOf(two, "allow").base)
  assert.deepEqual(entryChanges(two, "allow"), [])
  assert.deepEqual(startListsSave(two, random)?.body, { block: [Y] })
})

test("Discard during a conflict takes the new read of each list and its tag", () => {
  let state = readTwo()
  state = removeEntry(state, "block", "k-1")
  const after = withListsRead(state, { block: [X], allow: [Z, Y] }, TAG2, keyMaker("again")).state
  assert.deepEqual(waitingLists(after), ["block"])
  const discarded = discardLists(after)
  assert.deepEqual(waitingLists(discarded), [])
  assert.equal(discarded.etag, TAG2)
  assert.deepEqual(
    draftOf(discarded, "block").list.map((item) => [item.key, item.entry]),
    [["k-1", X]],
  )
  assert.equal(changeCount(discarded), 0)
})
