import assert from "node:assert/strict"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import { aboutDevices, initialSources, joinRows, takenIds } from "../../../lib/blocklists/edits.ts"
import { keyMaker } from "../../../lib/settings/list-changes.ts"
import {
  addEntry,
  draftOf,
  type ListsState,
  removeEntry,
  rowsOf,
  withListsRead,
} from "../../../lib/settings/lists-draft.ts"

// The rules of the draft itself are tested in tests/lib/settings/lists-draft.test.ts.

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
