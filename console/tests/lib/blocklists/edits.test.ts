import assert from "node:assert/strict"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import {
  aboutDevices,
  addSource,
  afterCheckClosed,
  checkAfterRead,
  readCounts,
  afterSourcesSave,
  discardSources,
  editSource,
  initialSources,
  joinRows,
  moveSource,
  pickList,
  removeSource,
  rowsOf,
  sourcesCheckOf,
  type SourcesState,
  sourceChanges,
  startSourcesCheck,
  startSourcesSave,
  takenIds,
  undoRemove,
  withFileRead,
} from "../../../lib/blocklists/edits.ts"
import { checkLines } from "../../../lib/settings/check.ts"
import { keyMaker } from "../../../lib/settings/list-changes.ts"

const TAG = '"41.0123456789abcdef0123456789abcdef"'
const TAG2 = '"42.0123456789abcdef0123456789abcdef"'
const A = { id: "a", url: "https://a.example/l", path: null }
const B = { id: "b", url: "https://b.example/l", path: null }
const C = { id: "c", path: "lists/c.txt", url: null }
const random = (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(7)

function read(entries = [A, B, C], etag = TAG, state = initialSources(), next = keyMaker("k")): SourcesState {
  return withFileRead(state, entries, etag, next).state
}

function ids(state: SourcesState): string[] {
  return state.list.map((item) => String(item.entry.id))
}

test("the first read gives a list with no change", () => {
  const state = read()
  assert.deepEqual(ids(state), ["a", "b", "c"])
  assert.equal(state.revision, 41)
  assert.deepEqual(sourceChanges(state), [])
})

test("an add goes at the end, and an edit, a move and a removal each mark their row", () => {
  const next = keyMaker("new")
  let state = read()
  const [a, b, c] = state.list
  assert.ok(a && b && c)
  state = addSource(state, { id: "d", url: "https://d.example/l" }, next)
  state = editSource(state, b.key, { ...B, subtree: false })
  state = moveSource(state, c.key, -1)
  state = removeSource(state, a.key)
  assert.deepEqual(ids(state), ["c", "b", "d"])
  const marks = rowsOf(state).map((row) => [row.entry.id, row.mark])
  assert.deepEqual(marks, [
    ["a", "removed"],
    ["c", "moved"],
    ["b", "changed"],
    ["d", "new"],
  ])
  assert.equal(sourceChanges(state).length, 4)
})

test("Undo puts a removed source back at its place", () => {
  let state = read()
  const b = state.list[1]
  assert.ok(b)
  state = removeSource(state, b.key)
  state = undoRemove(state, b.key)
  assert.deepEqual(ids(state), ["a", "b", "c"])
  assert.deepEqual(sourceChanges(state), [])
})

test("a removal of a source that the draft added drops it with no row", () => {
  let state = addSource(read(), { id: "d", url: "https://d.example/l" }, keyMaker("new"))
  const d = state.list[3]
  assert.ok(d)
  state = removeSource(state, d.key)
  assert.deepEqual(rowsOf(state).length, 3)
  assert.deepEqual(sourceChanges(state), [])
})

test("a move past either end does nothing", () => {
  const state = read()
  const a = state.list[0]
  const c = state.list[2]
  assert.ok(a && c)
  assert.deepEqual(ids(moveSource(state, a.key, -1)), ["a", "b", "c"])
  assert.deepEqual(ids(moveSource(state, c.key, 1)), ["a", "b", "c"])
})

test("the merge after a 409 with a base list that did not change keeps the review lines and gives no conflict", () => {
  let state = read()
  const c = state.list[2]
  assert.ok(c)
  state = moveSource(state, c.key, -1)
  const lines = sourceChanges(state)
  const after = withFileRead(state, [A, B, C], TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(sourceChanges(after.state), lines)
  assert.equal(after.state.etag, TAG2)
})

test("a read of another list with no edit takes the new list", () => {
  const after = withFileRead(read(), [A, C], TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(ids(after.state), ["a", "c"])
  assert.deepEqual(sourceChanges(after.state), [])
})

test("a read of another list over edits is a conflict, and Take the list of revision N takes the keys of the new read", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const after = withFileRead(state, [A, B], TAG2, keyMaker("again"))
  assert.equal(after.conflict, true)
  assert.equal(after.state.theirs?.revision, 42)
  assert.equal(startSourcesSave(after.state, random), null, "a conflict waits for a pick")
  const theirs = pickList(after.state, "theirs", keyMaker("pick"))
  assert.equal(theirs.theirs, null)
  assert.equal(theirs.etag, TAG2)
  assert.deepEqual(
    theirs.list.map((item) => item.key),
    ["pick-1", "pick-2"],
  )
  assert.deepEqual(sourceChanges(theirs), [])
  const mine = pickList(after.state, "mine", keyMaker("pick"))
  assert.equal(mine.theirs, null)
  assert.equal(mine.etag, TAG2)
  assert.deepEqual(ids(mine), ["b", "c"])
})

test("while a conflict waits, the rows, the count and the review keep the old base", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const rows = rowsOf(state)
  const lines = sourceChanges(state)
  const after = withFileRead(state, [A, B], TAG2, keyMaker("again")).state
  assert.deepEqual(rowsOf(after), rows)
  assert.deepEqual(sourceChanges(after), lines)
  assert.equal(after.etag, TAG, "the save waits for a pick, with the tag of the old read")
})

test("Keep your list after an edit of a source that the other change did not touch gives one Change line", () => {
  let state = read([A, B])
  const b = state.list[1]
  assert.ok(b)
  state = editSource(state, b.key, { ...B, subtree: false })
  const D = { id: "d", url: "https://d.example/l" }
  const after = withFileRead(state, [A, B, D], TAG2, keyMaker("again"))
  const mine = pickList(after.state, "mine", keyMaker("pick"))
  assert.deepEqual(
    sourceChanges(mine).map((line) => [line.kind, line.name]),
    [
      ["change", "b"],
      ["remove", "d"],
    ],
  )
})

test("a read equal to the draft takes the read with the keys of the draft, and no conflict", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const keys = state.list.map((item) => item.key)
  const after = withFileRead(state, [B, C], TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(sourceChanges(after.state), [])
  assert.deepEqual(
    after.state.list.map((item) => item.key),
    keys,
  )
})

test("a 409 of the save marks the draft stale, and the read after it gives the merge notice", () => {
  let state = read()
  const c = state.list[2]
  assert.ok(c)
  state = moveSource(state, c.key, -1)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const after = afterSourcesSave(start.state, start, {
    kind: "conflict",
    problem: { type: "/problems/stale-revision", title: "Moved", status: 409 },
  })
  assert.equal(after.state.stale, true)
  const merged = withFileRead(after.state, [A, B, C], TAG2, keyMaker("again"))
  assert.deepEqual(merged.notices, [{ kind: "info", phrase: { key: "settings.merged", values: { revision: 42 } } }])
  assert.equal(merged.state.stale, true, "the review says it until the next save")
  const next = startSourcesSave(merged.state, random)
  assert.equal(next?.state.stale, false)
})

test("an edit clears the refusal, and so does a new check", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const refused = afterSourcesSave(start.state, start, {
    kind: "refused",
    problem: { type: "/problems/invalid-configuration", title: "No", status: 422, setting: "url" },
    replay: false,
  }).state
  assert.ok(refused.refusal)
  assert.equal(undoRemove(refused, a.key).refusal, null)
  assert.equal(startSourcesCheck(refused, random)?.state.refusal, null)
})

test("a 413 of the save shows above the table and keeps the review open", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const problem = { type: "/problems/body-too-large", title: "Too large", status: 413 }
  const after = afterSourcesSave(start.state, start, { kind: "failed", problem })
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
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  assert.deepEqual(start.body, { source: [B, C] })
  assert.equal(start.etag, TAG)
  const unknown = afterSourcesSave(start.state, start, {
    kind: "unknown",
    problem: { type: "/problems/network", title: "No answer", status: 0 },
  })
  assert.equal(unknown.state.unknown, true)
  const again = startSourcesSave(unknown.state, () => new Uint8Array(16).fill(9))
  assert.equal(again?.key, start.key)
})

test("no save starts with no change or with no tag", () => {
  assert.equal(startSourcesSave(read(), random), null)
  // An empty ETag is no tag.
  let state = read([A], "")
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  assert.equal(startSourcesSave(state, random), null)
})

test("a saved change reads again, and the read of the saved list shows no change", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const saved = afterSourcesSave(start.state, start, { kind: "saved", revision: 42, stillStored: [] })
  assert.equal(saved.reload, true)
  assert.deepEqual(saved.notices, [
    { kind: "saved", phrase: { key: "settings.savedAs", values: { revision: 42 } }, revision: 42 },
  ])
  const after = withFileRead(saved.state, [B, C], TAG2, keyMaker("again"))
  assert.equal(after.conflict, false)
  assert.deepEqual(sourceChanges(after.state), [])
})

test("a refusal at a place marks the entry of the sent list, and a member alone marks none", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  const placed = afterSourcesSave(start.state, start, {
    kind: "refused",
    problem: { ...problem, setting: "source[1].url" },
    replay: false,
  })
  assert.equal(placed.state.refusal?.key, state.list[1]?.key)
  const alone = afterSourcesSave(start.state, start, {
    kind: "refused",
    problem: { ...problem, setting: "url" },
    replay: false,
  })
  assert.equal(alone.state.refusal?.key, null)
  assert.equal(alone.reload, false)
})

test("a conflict of the save reads again, and Discard goes back to the read", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const after = afterSourcesSave(start.state, start, {
    kind: "conflict",
    problem: { type: "/problems/stale-revision", title: "Moved", status: 409 },
  })
  assert.equal(after.reload, true)
  assert.deepEqual(sourceChanges(discardSources(after.state)), [])
})

test("joinRows takes the state of each row from the report of its id", () => {
  const state = addSource(read(), { id: "d", url: "https://d.example/l" }, keyMaker("new"))
  const reports = [{ id: "b", origin: "https://b.example/l", state: "ok" }] as SourceReport[]
  const rows = joinRows(rowsOf(state), reports)
  assert.deepEqual(
    rows.map((row) => [row.entry.id, row.report?.state ?? null, row.origin]),
    [
      ["a", null, "https://a.example/l"],
      ["b", "ok", "https://b.example/l"],
      ["c", null, "lists/c.txt"],
      ["d", null, "https://d.example/l"],
    ],
  )
  assert.equal(joinRows(rowsOf(state), null)[1]?.report, null)
})

test("Keep your list after a conflict gives the entries of the new read the keys of equal entries of the draft", () => {
  let state = read([A, B])
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const D = { id: "d", url: "https://d.example/l" }
  const after = withFileRead(state, [A, B, D], TAG2, keyMaker("again"))
  assert.equal(after.conflict, true)
  const mine = pickList(after.state, "mine", keyMaker("pick"))
  assert.deepEqual(
    sourceChanges(mine).map((line) => [line.kind, line.name]),
    [
      ["remove", "a"],
      ["remove", "d"],
    ],
  )
})

test("a check of the sources sends the body and the key that the save then sends", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const check = startSourcesCheck(state, random)
  assert.ok(check)
  assert.deepEqual(check.body, { source: [B, C] })
  assert.equal(check.etag, TAG)
  const save = startSourcesSave(check.state, () => new Uint8Array(16).fill(9))
  assert.equal(save?.key, check.key)
})

test("a 404 or a 405 of the check gives no check line", () => {
  const state = removeSource(read(), read().list[0]?.key ?? "")
  const check = startSourcesCheck(state, random)
  assert.ok(check)
  for (const status of [404, 405]) {
    const answer = sourcesCheckOf(check, { ok: false, problem: { type: "/problems/not-found", title: "No", status } })
    assert.equal(answer.check, null)
    assert.deepEqual(checkLines(answer.check, 1), [])
  }
})

test("a 422 of the check at source[1].url marks the review line of the second sent entry", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const check = startSourcesCheck(state, random)
  assert.ok(check)
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422, setting: "source[1].url" }
  const answer = sourcesCheckOf(check, { ok: false, problem })
  assert.equal(answer.check?.kind, "refused")
  assert.equal(answer.key, state.list[1]?.key)
  const alone = sourcesCheckOf(check, { ok: false, problem: { ...problem, setting: "url" } })
  assert.equal(alone.key, null)
  const accepted = sourcesCheckOf(check, {
    ok: true,
    data: { revision: 41, unchanged: false, results_owed: false, waits_for_restart: [] },
    etag: undefined,
  })
  assert.equal(accepted.check?.kind, "accepted")
})

test("the ids that a dialog cannot take hold the removed sources, and leave out the one that it edits", () => {
  let state = read()
  const [a, b] = state.list
  assert.ok(a && b)
  state = removeSource(state, a.key)
  assert.deepEqual(takenIds(state, null), ["a", "b", "c"])
  assert.deepEqual(takenIds(state, b.key), ["a", "c"])
})

test("a refusal about clients.toml links to the Devices page", () => {
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  assert.equal(aboutDevices({ problem: { ...problem, file: "/srv/config/clients.toml" }, key: null }), true)
  assert.equal(aboutDevices({ problem: { ...problem, file: "/srv/config/blocking.toml" }, key: null }), false)
  assert.equal(aboutDevices(null), false)
})

test("a read with no edit, a read equal to the draft and Take the list clear the lines of the last save", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const start = startSourcesSave(state, random)
  assert.ok(start)
  const dirty = {
    ...afterSourcesSave(start.state, start, {
      kind: "unknown",
      problem: { type: "/problems/network", title: "No answer", status: 0 },
    }).state,
    stale: true,
    refusal: { problem: { type: "/problems/x", title: "No", status: 422 }, key: null },
    checked: { key: "c", body: { source: [] } },
  }
  const clean = (value: SourcesState) => [value.pending, value.unknown, value.stale, value.refusal, value.checked]
  assert.deepEqual(clean(withFileRead(dirty, [B, C], TAG2, keyMaker("x")).state), [null, false, false, null, null])
  assert.deepEqual(clean(withFileRead(discardSources(dirty), [A], TAG2, keyMaker("x")).state), [
    null,
    false,
    false,
    null,
    null,
  ])
  const conflict = withFileRead(dirty, [A], TAG2, keyMaker("x")).state
  assert.ok(conflict.theirs)
  assert.deepEqual(clean(pickList({ ...conflict, ...dirty, theirs: conflict.theirs }, "theirs", keyMaker("y"))), [
    null,
    false,
    false,
    null,
    null,
  ])
})

test("a closed review and a new check clear the stale line", () => {
  const state = { ...removeSource(read(), "k-1"), stale: true }
  assert.equal(afterCheckClosed(state, null).stale, false)
  assert.equal(startSourcesCheck(state, random)?.state.stale, false)
})

test("a conflict goes when the draft has no edit left", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const conflict = withFileRead(state, [A], TAG2, keyMaker("x")).state
  assert.ok(conflict.theirs)
  assert.equal(undoRemove(conflict, a.key).theirs, null)
})

test("a second read during a conflict replaces the read that waits, and a read equal to the base ends the conflict", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  state = removeSource(state, a.key)
  const first = withFileRead(state, [A], TAG2, keyMaker("x")).state
  const TAG3 = '"43.0123456789abcdef0123456789abcdef"'
  const second = withFileRead(first, [A, C], TAG3, keyMaker("y")).state
  assert.equal(second.theirs?.revision, 43)
  assert.deepEqual(second.theirs?.list, [A, C])
  const back = withFileRead(second, [A, B, C], TAG3, keyMaker("z"))
  assert.equal(back.conflict, false)
  assert.equal(back.state.theirs, null)
  assert.deepEqual(ids(back.state), ["b", "c"])
})

test("Keep your list after a removal and a new source of the same id gives one Change line", () => {
  let state = read([A, B])
  const b = state.list[1]
  assert.ok(b)
  state = removeSource(state, b.key)
  state = addSource(state, { id: "b", url: "https://b.example/other" }, keyMaker("new"))
  const D = { id: "d", url: "https://d.example/l" }
  const after = withFileRead(state, [A, B, D], TAG2, keyMaker("again")).state
  const mine = pickList(after, "mine", keyMaker("pick"))
  assert.deepEqual(
    sourceChanges(mine).map((line) => [line.kind, line.name]),
    [
      ["change", "b"],
      ["remove", "d"],
    ],
  )
})

test("a read counts only where no save or pick came after its start", () => {
  assert.equal(readCounts(3, 3), true)
  assert.equal(readCounts(3, 4), false)
})

test("a read checks again only while the review is open and the draft can save", () => {
  let state = read()
  const a = state.list[0]
  assert.ok(a)
  assert.equal(checkAfterRead(true, state), false, "no change to check")
  state = removeSource(state, a.key)
  assert.equal(checkAfterRead(true, state), true)
  assert.equal(checkAfterRead(false, state), false)
})
