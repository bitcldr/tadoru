// The names and the line of a field that picks a shared key, of
// features/settings/shared-key.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import { keyNames, keyNote } from "../../../features/settings/shared-key.ts"
import type { TsigKeys } from "../../../lib/api/tsig-keys.ts"

const read = (names: string[], fault: string | null = null) =>
  ({ keys: names.map((name) => ({ name, used_by: [] })), fault }) as unknown as TsigKeys

test("the list holds the keys of the server, then the name of the file and the pick, each once", () => {
  assert.deepEqual(keyNames(read(["a.example", "b.example"]), null, ""), ["a.example", "b.example"])
  assert.deepEqual(keyNames(read(["a.example", "b.example"]), "a.example", "b.example"), ["a.example", "b.example"])
  assert.deepEqual(keyNames(read(["a.example"]), "gone.example", "gone.example"), ["a.example", "gone.example"])
  assert.deepEqual(keyNames(read(["a.example"]), "gone.example", "a.example"), ["a.example", "gone.example"])
  assert.deepEqual(keyNames(read(["a.example"]), "old.example", "new.example"), [
    "a.example",
    "old.example",
    "new.example",
  ])
})

test("with no read, the list holds the name of the file and the pick alone", () => {
  assert.deepEqual(keyNames(undefined, "a.example", "a.example"), ["a.example"])
  assert.deepEqual(keyNames(undefined, "a.example", ""), ["a.example"])
  assert.deepEqual(keyNames(undefined, null, ""), [])
})

test("the line names a key that the server does not hold, a file that does not read, and an empty list", () => {
  const line = (list: TsigKeys, input: string) => {
    const note = keyNote(list, input)
    return note === null ? null : [note.key, note.values, note.warns]
  }
  assert.equal(line(read(["a.example"]), "a.example"), null)
  assert.equal(line(read(["a.example"]), ""), null)
  assert.deepEqual(line(read(["a.example"]), "b.example"), ["settings.sharedKey.notHeld", { name: "b.example" }, true])
  assert.deepEqual(line(read([]), "b.example"), ["settings.sharedKey.notHeld", { name: "b.example" }, true])
  assert.deepEqual(line(read([]), ""), ["settings.sharedKey.empty", {}, false])
  // While the file does not read, the list says nothing about a key.
  assert.deepEqual(line(read([], "unreadable"), "b.example"), ["settings.sharedKey.fault", {}, true])
})
