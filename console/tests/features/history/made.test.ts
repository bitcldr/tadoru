// What one revision changed, features/history/made.ts: a value with the value before it, and a list with
// the entries that came, went and changed.
import assert from "node:assert/strict"
import { test } from "node:test"

import { madeFiles, valueChange } from "../../../features/history/made.ts"

const DEFAULT = { key: "revisions.preview.default", values: {} }

test("a plain value has the value before it and the value after it, and an absent one is the default", () => {
  assert.deepEqual(valueChange(2, 4), { kind: "values", before: "2", after: "4" })
  assert.deepEqual(valueChange(undefined, false), { kind: "values", before: DEFAULT, after: "false" })
  assert.deepEqual(valueChange("nxdomain", undefined), { kind: "values", before: '"nxdomain"', after: DEFAULT })
})

test("a list shows the entries that came and went, with the count of the others", () => {
  assert.deepEqual(valueChange(["10.0.0.0/8", "::1"], ["::1", "192.0.2.0/24"]), {
    kind: "entries",
    added: [{ name: "192.0.2.0/24", rest: null }],
    removed: [{ name: "10.0.0.0/8", rest: null }],
    changed: [],
    same: 1,
  })
})

test("an entry of the same id, name or pattern that differs is changed, not gone and new", () => {
  const before = [{ name: "ads.example.net" }, { name: "old.example.net" }]
  const after = [{ name: "ads.example.net", note: "banner" }, { pattern: "^ads" }]
  assert.deepEqual(valueChange(before, after), {
    kind: "entries",
    added: [{ name: "^ads", rest: null }],
    removed: [{ name: "old.example.net", rest: null }],
    changed: [{ name: "ads.example.net", before: null, after: 'note: "banner"' }],
    same: 0,
  })
})

test("a list of tables that the file did not hold is empty, and an absent list of values is the default", () => {
  assert.deepEqual(valueChange(undefined, [{ id: "ads", path: "ads.txt" }]), {
    kind: "entries",
    added: [{ name: "ads", rest: 'path: "ads.txt"' }],
    removed: [],
    changed: [],
    same: 0,
  })
  assert.deepEqual(valueChange(undefined, ["::1"]), { kind: "values", before: DEFAULT, after: '["::1"]' })
})

test("a list whose order alone changed shows both lists", () => {
  assert.deepEqual(valueChange(["a", "b"], ["b", "a"]), { kind: "values", before: '["a", "b"]', after: '["b", "a"]' })
})

test("the files of each page follow each other, and a file of records has no settings", () => {
  const files = madeFiles([
    { revision: 3, before: 2, files: [{ file: "server.toml", change: "replaced", settings: [] }], next: "server.toml" },
    { revision: 3, before: 2, files: [{ file: "zones/a/records.zone", change: "added" }] },
  ])
  assert.deepEqual(
    files.map(({ line, settings }) => [line.text.key, settings]),
    [
      ["revisions.change.layout", []],
      ["revisions.change.added", null],
    ],
  )
})
