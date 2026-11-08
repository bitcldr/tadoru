import assert from "node:assert/strict"
import { test } from "node:test"

import {
  accessInput,
  accessLine,
  accessRows,
  accessValue,
  addRow,
  invalidRows,
  removeRow,
  rowNames,
  rowOfProblem,
  rowsOfInput,
  typedBang,
} from "../../../lib/drafts/access.ts"

const ROWS = [
  { deny: false, entry: "10.0.0.0/8" },
  { deny: true, entry: "10.1.0.0/16" },
  { deny: false, entry: "10.1.2.0/24" },
]

test("an entry with ! is a deny row with the rest of the entry, and one without is an allow row", () => {
  assert.deepEqual(accessRows(["10.0.0.0/8", "!10.1.0.0/16", "10.1.2.0/24"]), ROWS)
  assert.deepEqual(accessRows(["::1"]), [{ deny: false, entry: "::1" }])
})

test("a value that is no list gives no row", () => {
  assert.deepEqual(accessRows(null), [])
  assert.deepEqual(accessRows(undefined), [])
  assert.deepEqual(accessRows("10.0.0.0/8"), [])
})

test("the input is the JSON text of the rows, and reads back as the same rows", () => {
  const input = accessInput(ROWS)
  assert.equal(input.startsWith('[{"deny":false,"entry":"10.0.0.0/8"}'), true)
  assert.deepEqual(rowsOfInput(input), ROWS)
  assert.deepEqual(rowsOfInput("not json"), [])
  assert.deepEqual(rowsOfInput('{"deny":true}'), [])
  assert.deepEqual(rowsOfInput('[{"deny":"yes"}, 4]'), [
    { deny: false, entry: "" },
    { deny: false, entry: "" },
  ])
})

test("the value writes ! before a deny row, trims each entry and keeps the order of the rows", () => {
  const input = accessInput([
    { deny: false, entry: " 10.0.0.0/8 " },
    { deny: true, entry: "10.1.0.0/16" },
  ])
  assert.deepEqual(accessValue(input), { ok: true, value: ["10.0.0.0/8", "!10.1.0.0/16"] })
})

test("a row with no address goes out of the value", () => {
  const input = accessInput([
    { deny: true, entry: "  " },
    { deny: false, entry: "10.0.0.0/8" },
    { deny: false, entry: "" },
  ])
  assert.deepEqual(accessValue(input), { ok: true, value: ["10.0.0.0/8"] })
  assert.deepEqual(accessValue("[]"), { ok: true, value: [] })
})

test("a typed ! gives the error and no value, in an allow row and in a deny row", () => {
  const bang = { ok: false, problem: { key: "settings.access.bang", values: {} } }
  assert.deepEqual(accessValue(accessInput([{ deny: false, entry: " !10.1.0.0/16" }])), bang)
  assert.deepEqual(accessValue(accessInput([{ deny: true, entry: "!10.1.0.0/16" }])), bang)
  assert.equal(typedBang({ deny: false, entry: " !10.1.0.0/16" }), true)
  assert.equal(typedBang({ deny: false, entry: "10.1.0.0/16!" }), false)
})

test("the line of an entry says Allow or Deny, with the address alone", () => {
  assert.deepEqual(accessLine("10.0.0.0/8"), { key: "settings.access.line.allow", values: { entry: "10.0.0.0/8" } })
  assert.deepEqual(accessLine("!10.1.0.0/16"), { key: "settings.access.line.deny", values: { entry: "10.1.0.0/16" } })
})

test("rowOfProblem gives the row of the index of the sent list", () => {
  const input = accessInput(ROWS)
  assert.equal(rowOfProblem(input, "allow_recursion[0]"), 0)
  assert.equal(rowOfProblem(input, "allow_recursion[2]"), 2)
})

test("rowOfProblem skips each row with no address, which the save does not send", () => {
  const input = accessInput([
    { deny: false, entry: "10.0.0.0/8" },
    { deny: false, entry: " " },
    { deny: true, entry: "10.1.0.0/16" },
  ])
  // The sent list is ["10.0.0.0/8", "!10.1.0.0/16"], so index 1 is the third row.
  assert.equal(rowOfProblem(input, "encrypted_allow_recursion[1]"), 2)
})

test("rowOfProblem gives null with no index, and for an index past the rows", () => {
  const input = accessInput(ROWS)
  assert.equal(rowOfProblem(input, "allow_recursion"), null)
  assert.equal(rowOfProblem(input, undefined), null)
  assert.equal(rowOfProblem(input, "allow_recursion[3]"), null)
})

test("Add an entry adds an empty allow row at the end, and its input takes the focus", () => {
  assert.deepEqual(addRow(ROWS), { rows: [...ROWS, { deny: false, entry: "" }], focus: 3 })
  assert.deepEqual(addRow([]), { rows: [{ deny: false, entry: "" }], focus: 0 })
})

test("Remove gives the focus to the next row, or to Add an entry after the last row", () => {
  assert.deepEqual(removeRow(ROWS, 0), { rows: ROWS.slice(1), focus: 0 })
  assert.deepEqual(removeRow(ROWS, 1), { rows: [...ROWS.slice(0, 1), ...ROWS.slice(2)], focus: 1 })
  assert.deepEqual(removeRow(ROWS, 2), { rows: ROWS.slice(0, 2), focus: "add" })
  assert.deepEqual(removeRow(ROWS.slice(0, 1), 0), { rows: [], focus: "add" })
})

test("each part of a row has a name with the number of its row", () => {
  assert.deepEqual(rowNames(1), {
    action: { key: "settings.access.action", values: { number: 2 } },
    entry: { key: "settings.access.entry", values: { number: 2 } },
    remove: { key: "settings.access.removeEntry", values: { number: 2 } },
  })
})

// CA-A-003: the server of today names the list alone, so a refusal marks
// every row. A later server that names the entry marks its row alone.
test("invalidRows marks a typed ! alone while no refusal holds the field", () => {
  const input = accessInput([...ROWS, { deny: false, entry: "!10.2.0.0/16" }])
  assert.deepEqual(invalidRows(input, false, "allow_recursion[0]"), [false, false, false, true])
})

test("invalidRows marks the row of a refusal that names an entry, past an empty row", () => {
  const input = accessInput([{ deny: false, entry: "" }, ...ROWS])
  assert.deepEqual(invalidRows(input, true, "allow_recursion[1]"), [false, false, true, false])
})

test("invalidRows marks every row of a refusal that names no entry, or an entry past the rows", () => {
  const input = accessInput(ROWS)
  assert.deepEqual(invalidRows(input, true, "allow_recursion"), [true, true, true])
  assert.deepEqual(invalidRows(input, true, undefined), [true, true, true])
  assert.deepEqual(invalidRows(input, true, "allow_recursion[7]"), [true, true, true])
})
