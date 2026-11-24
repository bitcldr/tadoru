import assert from "node:assert/strict"
import { test } from "node:test"

import {
  draftTtls,
  emptyDraft,
  withEdit,
  withReplace,
  withSetTtl,
} from "../../../../features/zones/records/records-draft.ts"
import { changedLines, rowMark } from "../../../../features/zones/records/row-marks.ts"

const WWW = "www.home.arpa. 3600 IN A 192.168.1.10"
const WWW2 = "www.home.arpa. 3600 IN A 192.168.1.11"
const MAIL = "mail.home.arpa. 300 IN A 192.168.1.40"
const NAS = "nas.home.arpa. 300 IN A 192.168.1.20"

function read(lines: [string, boolean][], complete = true) {
  return { lines: lines.map(([record, off]) => ({ record, off })), complete }
}

test("rowMark gives the word of a change of the row, struck through only for a removal", () => {
  assert.deepEqual(rowMark({ kind: "remove", line: WWW }, false), {
    word: "zones.edit.removed",
    struck: true,
    undo: "row",
  })
  assert.deepEqual(rowMark({ kind: "turnOff", line: WWW }, true), {
    word: "zones.edit.turningOff",
    struck: false,
    undo: "row",
  })
  assert.equal(rowMark({ kind: "edit", old: WWW, line: "x" }, false)?.word, "zones.edit.changed")
  assert.equal(rowMark({ kind: "turnOn", line: WWW }, false)?.word, "zones.edit.turningOn")
})

test("rowMark gives Replaced to a row that leaves with no change of its own, and nothing to a plain row", () => {
  assert.deepEqual(rowMark(undefined, true), { word: "zones.replaceSet.replaced", struck: true, undo: "replace" })
  assert.equal(rowMark(undefined, false), null)
  assert.equal(rowMark({ kind: "add", line: WWW }, false), null)
})

test("changedLines holds the rows with a change and the rows that a replace removes", () => {
  const draft = withReplace(
    withEdit(withEdit(emptyDraft(), { kind: "remove", line: MAIL }), {
      kind: "add",
      line: "www.home.arpa. IN A 192.168.1.30",
    }),
    "www.home.arpa.",
    "A",
  )
  const lines = read([
    [MAIL, false],
    [NAS, false],
    [WWW, false],
    [WWW2, true],
  ])
  assert.deepEqual([...changedLines(draft, lines)].sort(), [MAIL, WWW].sort())
  assert.deepEqual([...changedLines(draft, null)], [MAIL])
})

test("draftTtls gives each set the new TTL, else the TTL that the adds of a replaced set state", () => {
  const add = withEdit(emptyDraft(), { kind: "add", line: "www.home.arpa. 300 IN A 192.168.1.10" })
  assert.deepEqual([...draftTtls(add)], [])
  const replaced = withReplace(add, "www.home.arpa.", "A")
  assert.deepEqual([...draftTtls(replaced)], [["www.home.arpa. A", 300]])
  assert.deepEqual([...draftTtls(withSetTtl(replaced, WWW, "300"))], [["www.home.arpa. A", 300]])
  const retimed = withSetTtl(emptyDraft(), MAIL, "600")
  assert.deepEqual([...draftTtls(retimed)], [["mail.home.arpa. A", 600]])
  const noTtl = withReplace(
    withEdit(emptyDraft(), { kind: "add", line: "www.home.arpa. IN A 192.168.1.10" }),
    "www.home.arpa.",
    "A",
  )
  assert.deepEqual([...draftTtls(noTtl)], [])
})
