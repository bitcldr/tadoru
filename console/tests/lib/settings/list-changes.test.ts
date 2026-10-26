import assert from "node:assert/strict"
import { test } from "node:test"

import {
  type Keyed,
  keyedOf,
  keyMaker,
  listChanges,
  plainEntries,
  rekeyed,
  sameEntries,
} from "../../../lib/settings/list-changes.ts"

const nameOf = (entry: Readonly<Record<string, unknown>>) => String(entry.id ?? entry.pattern ?? "")

function keyed(...ids: string[]): Keyed[] {
  return ids.map((id) => ({ key: `k-${id}`, entry: { id } }))
}

function pick(list: readonly Keyed[], ...ids: string[]): Keyed[] {
  return ids.map((id) => {
    const found = list.find((item) => item.entry.id === id)
    assert.ok(found, id)
    return found
  })
}

test("keyedOf gives each entry a key of the console, and keyMaker counts", () => {
  const next = keyMaker("source")
  const list = keyedOf([{ id: "a" }, { id: "b" }], next)
  assert.deepEqual(list, [
    { key: "source-1", entry: { id: "a" } },
    { key: "source-2", entry: { id: "b" } },
  ])
  assert.equal(next(), "source-3")
})

test("plainEntries gives the entries with no key, to send", () => {
  assert.deepEqual(plainEntries(keyed("a", "b")), [{ id: "a" }, { id: "b" }])
})

test("sameEntries compares by value, with a null member the same as a member left out", () => {
  assert.ok(sameEntries([{ id: "a", url: "u", path: null }], [{ url: "u", id: "a" }]))
  assert.ok(!sameEntries([{ id: "a" }], [{ id: "b" }]))
  assert.ok(!sameEntries([{ id: "a" }, { id: "b" }], [{ id: "b" }, { id: "a" }]))
  assert.ok(!sameEntries([{ id: "a" }], []))
})

test("a read again with a list that equals the base by value keeps the keys", () => {
  const base = keyed("a", "b")
  const next = keyMaker("new")
  assert.deepEqual(rekeyed(base, [{ id: "a", path: null }, { id: "b" }], next), [
    { key: "k-a", entry: { id: "a", path: null } },
    { key: "k-b", entry: { id: "b" } },
  ])
})

test("a read again with a list that differs takes new keys", () => {
  const base = keyed("a", "b")
  const keys = rekeyed(base, [{ id: "a" }, { id: "c" }], keyMaker("new")).map((item) => item.key)
  assert.deepEqual(keys, ["new-1", "new-2"])
})

test("two equal lists give no change", () => {
  const list = keyed("a", "b", "c")
  assert.deepEqual(listChanges(list, [...list], new Set(), nameOf), [])
})

test("an add, a change and a removal each give one line", () => {
  const before = keyed("a", "b", "c")
  const changed = { key: "k-b", entry: { id: "b", url: "https://b.example/l" } }
  const added = { key: "n-1", entry: { id: "d" } }
  const after = [before[0] as Keyed, changed, added]
  assert.deepEqual(listChanges(before, after, new Set(), nameOf), [
    { kind: "change", key: "k-b", name: "b", members: ["url"] },
    { kind: "add", key: "n-1", name: "d" },
    { kind: "remove", key: "k-c", name: "c" },
  ])
})

test("the removal of the first of three entries gives one removal and no move", () => {
  const before = keyed("a", "b", "c")
  assert.deepEqual(listChanges(before, before.slice(1), new Set(), nameOf), [{ kind: "remove", key: "k-a", name: "a" }])
})

test("the removal of the first of three patterns gives exactly one removal", () => {
  const before: Keyed[] = [
    { key: "p-1", entry: { pattern: "ads" } },
    { key: "p-2", entry: { pattern: "ads" } },
    { key: "p-3", entry: { pattern: "track" } },
  ]
  assert.deepEqual(listChanges(before, before.slice(1), new Set(), nameOf), [
    { kind: "remove", key: "p-1", name: "ads" },
  ])
})

test("one Move up gives one move line, which names the entry that moved", () => {
  const before = keyed("a", "b", "c")
  const after = pick(before, "a", "c", "b")
  assert.deepEqual(listChanges(before, after, new Set(["k-c"]), nameOf), [
    { kind: "move", key: "k-c", name: "c", from: 3, to: 2 },
  ])
  // The same order with b in the record of the moves names b.
  assert.deepEqual(listChanges(before, after, new Set(["k-b"]), nameOf), [
    { kind: "move", key: "k-b", name: "b", from: 2, to: 3 },
  ])
})

test("a move after a removal counts both places among the entries that stay", () => {
  const before = keyed("a", "b", "c", "d")
  const after = pick(before, "b", "d", "c")
  assert.deepEqual(listChanges(before, after, new Set(["k-d"]), nameOf), [
    { kind: "move", key: "k-d", name: "d", from: 3, to: 2 },
    { kind: "remove", key: "k-a", name: "a" },
  ])
})

test("a, b, c with a removed and b moved below c gives Move b from 1 to 2", () => {
  const before = keyed("a", "b", "c")
  const after = pick(before, "c", "b")
  assert.deepEqual(listChanges(before, after, new Set(["k-b"]), nameOf), [
    { kind: "move", key: "k-b", name: "b", from: 1, to: 2 },
    { kind: "remove", key: "k-a", name: "a" },
  ])
})

test("a source moved from first to last in a list of 300 gives one move line", () => {
  const ids = Array.from({ length: 300 }, (_, index) => `s${index}`)
  const before = keyed(...ids)
  const after = [...before.slice(1), before[0] as Keyed]
  assert.deepEqual(listChanges(before, after, new Set(["k-s0"]), nameOf), [
    { kind: "move", key: "k-s0", name: "s0", from: 1, to: 300 },
  ])
})

test("a list of 10,000 with no moves gives exactly its removal, its change and its add", () => {
  const ids = Array.from({ length: 10_000 }, (_, index) => `n${index}`)
  const before = keyed(...ids)
  const after = before.filter((item) => item.key !== "k-n10")
  after[5000] = { key: after[5000]?.key ?? "", entry: { id: after[5000]?.entry.id, note: "new" } }
  after.push({ key: "new-1", entry: { id: "added" } })
  const started = performance.now()
  const lines = listChanges(before, after, new Set(), nameOf, { moves: false })
  assert.ok(performance.now() - started < 1000, "the review of a long list takes less than a second")
  assert.deepEqual(lines, [
    { kind: "change", key: "k-n5001", name: "n5001", members: ["note"] },
    { kind: "add", key: "new-1", name: "added" },
    { kind: "remove", key: "k-n10", name: "n10" },
  ])
})

test("b up, then c up twice, gives one line Move c from 3 to 1, and no line for b", () => {
  const before = keyed("a", "b", "c")
  const after = pick(before, "c", "b", "a")
  assert.deepEqual(listChanges(before, after, new Set(["k-b", "k-c"]), nameOf), [
    { kind: "move", key: "k-c", name: "c", from: 3, to: 1 },
  ])
})

test("ten entries where the first changes and one in the middle moves up give a change and a move", () => {
  const before = keyed("e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8", "e9")
  const after = pick(before, "e0", "e1", "e2", "e3", "e5", "e4", "e6", "e7", "e8", "e9")
  after[0] = { key: "k-e0", entry: { id: "e0", subtree: false } }
  assert.deepEqual(listChanges(before, after, new Set(["k-e5"]), nameOf), [
    { kind: "change", key: "k-e0", name: "e0", members: ["subtree"] },
    { kind: "move", key: "k-e5", name: "e5", from: 6, to: 5 },
  ])
})

test("a list of 10,000 with moves on and one removal gives the removal alone", () => {
  const before = keyed(...Array.from({ length: 10_000 }, (_, index) => `m${index}`))
  const after = before.filter((item) => item.key !== "k-m4000")
  const started = performance.now()
  const lines = listChanges(before, after, new Set(), nameOf)
  assert.ok(performance.now() - started < 1000, "the review of a long list takes less than a second")
  assert.deepEqual(lines, [{ kind: "remove", key: "k-m4000", name: "m4000" }])
})

test("a list with no moves gives no move line, also where its order differs", () => {
  const before = keyed("a", "b")
  assert.deepEqual(listChanges(before, pick(before, "b", "a"), new Set(), nameOf, { moves: false }), [])
})

test("a move and a change of one entry give both lines", () => {
  const before = keyed("a", "b")
  const after = [{ key: "k-b", entry: { id: "b", subtree: false } }, before[0] as Keyed]
  assert.deepEqual(listChanges(before, after, new Set(["k-b"]), nameOf), [
    { kind: "move", key: "k-b", name: "b", from: 2, to: 1 },
    { kind: "change", key: "k-b", name: "b", members: ["subtree"] },
  ])
})

test("two entries with the same text stay apart by their keys", () => {
  const before: Keyed[] = [
    { key: "p-1", entry: { pattern: "ads" } },
    { key: "p-2", entry: { pattern: "ads" } },
  ]
  const after: Keyed[] = [before[0] as Keyed, { key: "p-2", entry: { pattern: "ads", invert: true } }]
  assert.deepEqual(listChanges(before, after, new Set(), nameOf), [
    { kind: "change", key: "p-2", name: "ads", members: ["invert"] },
  ])
})

test("a read again that equals the base by value keeps the keys, so the review lines stay", () => {
  const base = keyed("a", "b")
  const draft: Keyed[] = [base[1] as Keyed, base[0] as Keyed]
  const lines = listChanges(base, draft, new Set(["k-b"]), nameOf)
  const again = rekeyed(base, [{ id: "a" }, { id: "b" }], keyMaker("new"))
  assert.deepEqual(listChanges(again, draft, new Set(["k-b"]), nameOf), lines)
})

test("a read again that differs gives new keys, and a list against itself gives no line", () => {
  const base = keyed("a")
  const read = rekeyed(base, [{ id: "a" }, { id: "b" }], keyMaker("new"))
  assert.deepEqual(
    read.map((item) => item.key),
    ["new-1", "new-2"],
  )
  assert.deepEqual(listChanges(read, read, new Set(), nameOf), [])
})
