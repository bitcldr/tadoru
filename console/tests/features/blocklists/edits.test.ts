import assert from "node:assert/strict"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import {
  aboutDevices,
  addedUploads,
  initialSources,
  joinRows,
  readEntry,
  removalAction,
  takenIds,
} from "../../../features/blocklists/edits.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import {
  addEntry,
  draftOf,
  editEntry,
  type ListsState,
  removeEntry,
  rowsOf,
  withListsRead,
} from "../../../lib/drafts/lists-draft.ts"

// The rules of the draft itself are tested in tests/lib/drafts/lists-draft.test.ts.

const TAG = '"41.0123456789abcdef0123456789abcdef"'
const A = { id: "a", url: "https://a.example/l", path: null }
const B = { id: "b", url: "https://b.example/l", path: null }
const C = { id: "c", path: "lists/c.txt", url: null }

function read(entries = [A, B, C]): ListsState {
  return withListsRead(initialSources(), { source: entries }, TAG, keyMaker("k")).state
}

test("the draft of the sources is one list that moves and keeps its ids", () => {
  const state = initialSources()
  assert.deepEqual(
    state.specs.map((spec) => [spec.name, spec.moves, spec.id]),
    [["source", true, "id"]],
  )
  assert.equal(state.specs[0]?.nameOf(A), "a")
})

test("joinRows takes the state of each row from the report of its id", () => {
  const state = addEntry(read(), "source", { id: "d", url: "https://d.example/l" }, keyMaker("new"))
  const reports = [{ id: "b", origin: "https://b.example/l", state: "ok" }] as SourceReport[]
  const rows = joinRows(rowsOf(state, "source"), reports)
  assert.deepEqual(
    rows.map((row) => [row.entry.id, row.report?.state ?? null, row.origin]),
    [
      ["a", null, "https://a.example/l"],
      ["b", "ok", "https://b.example/l"],
      ["c", null, "lists/c.txt"],
      ["d", null, "https://d.example/l"],
    ],
  )
  assert.equal(joinRows(rowsOf(state, "source"), null)[1]?.report, null)
})

test("the ids that a dialog cannot take hold the removed sources, and leave out the one that it edits", () => {
  let state = read()
  const [a, b] = draftOf(state, "source").list
  assert.ok(a && b)
  state = removeEntry(state, "source", a.key)
  assert.deepEqual(takenIds(state, null), ["a", "b", "c"])
  assert.deepEqual(takenIds(state, b.key), ["a", "c"])
})

test("a refusal about clients.toml links to the Devices page", () => {
  const problem = { type: "/problems/invalid-configuration", title: "No", status: 422 }
  assert.equal(aboutDevices({ problem: { ...problem, file: "/srv/config/clients.toml" }, key: null }), true)
  assert.equal(aboutDevices({ problem: { ...problem, file: "/srv/config/blocking.toml" }, key: null }), false)
  assert.equal(aboutDevices(null), false)
})

test("readEntry gives the entry of the read, and none for a source that the draft added", () => {
  let state = read()
  const [a] = draftOf(state, "source").list
  assert.ok(a)
  state = editEntry(state, "source", a.key, { ...A, action: "allow" })
  assert.deepEqual(readEntry(state, a.key), A)
  state = addEntry(state, "source", { id: "d", url: "https://d.example/l" }, keyMaker("new"))
  const added = draftOf(state, "source").added[0]
  assert.ok(added)
  assert.equal(readEntry(state, added), undefined)
  assert.equal(readEntry(state, "gone"), undefined)
})

// The question of "Remove" says what the list does now, and an edit in the
// draft does not serve before the save.
test("removalAction takes the read, else the report, and the draft only for an added source", () => {
  const allowA = { ...A, action: "allow" }
  let state = read([allowA, B])
  const [a, b] = draftOf(state, "source").list
  assert.ok(a && b)
  state = editEntry(state, "source", a.key, { ...allowA, action: null })
  state = editEntry(state, "source", b.key, { ...B, action: "allow" })
  assert.equal(removalAction(state, a.key, null), "allow")
  assert.equal(removalAction(state, b.key, null), "block")
  const report = { id: "x", action: "allow" } as SourceReport
  assert.equal(removalAction(state, "gone", report), "allow")
  assert.equal(removalAction(state, "gone", null), "block")
  state = addEntry(state, "source", { id: "d", url: "https://d.example/l", action: "allow" }, keyMaker("new"))
  const added = draftOf(state, "source").added[0]
  assert.ok(added)
  assert.equal(removalAction(state, added, { id: "d", action: "block" } as SourceReport), "allow")
})

// Another session uploaded a list while this page held a change (ADR-069.5).
test("the uploaded lists that a newer read adds over the read before it and the draft", () => {
  const ours = { id: "ours", path: "blocklists/ours.txt" }
  const tiny = { id: "tiny", path: "./blocklists/tiny.txt" }
  // No new upload: the newer read changed a list at a web address alone.
  assert.deepEqual(addedUploads([A, B, ours], [A, ours], [A, ours]), [])
  assert.deepEqual(addedUploads([A, C], [A], [A]), [])
  // A new upload, and a new version of a list that the base and the draft hold.
  assert.deepEqual(addedUploads([A, ours, tiny], [A, ours], [A, { ...ours, action: "allow" }]), ["tiny"])
  // The base holds ours and the draft removes it: the newer read does not add it.
  assert.deepEqual(addedUploads([A, ours], [A, ours], [A]), [])
  // The draft holds the id at a web address, so "Keep your list" drops the upload.
  const web = { id: "ours", url: "https://o.example/l" }
  assert.deepEqual(addedUploads([ours, tiny], [web], [web]), ["ours", "tiny"])
})
