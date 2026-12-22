import assert from "node:assert/strict"
import { test } from "node:test"

import { findRecords, isFinding, typeCounts } from "../../../../features/zones/records/record-find.ts"

const line = (record: string, comment?: string) => ({ record, off: false, ...(comment ? { comment } : {}) })
const NAS = line("nas.home.arpa. 300 IN A 192.168.1.10")
const NAS6 = line("nas.home.arpa. 300 IN AAAA 2001:db8::10")
const PRINTER = line("printer.home.arpa. 300 IN A 192.168.1.20", "Second floor")
const MX = line("home.arpa. 300 IN MX 10 mail.example.com.")
const ALL = [MX, NAS, NAS6, PRINTER]
const found = (text: string, type = "") => findRecords(ALL, { text, type }, "home.arpa.")

test("a search with no text and no type gives every record", () => {
  assert.equal(isFinding({ text: "  ", type: "" }), false)
  assert.equal(isFinding({ text: "", type: "A" }), true)
  assert.deepEqual(found("  "), ALL)
})

test("the text finds a part of the name, of the data and of the comment, in any case", () => {
  assert.deepEqual(found("NAS"), [NAS, NAS6])
  assert.deepEqual(found("168.1.2"), [PRINTER])
  assert.deepEqual(found("example"), [MX])
  assert.deepEqual(found("second"), [PRINTER])
  assert.deepEqual(found("300"), [], "the TTL is not in it")
})

// Every name of the zone ends with the name of the zone, so a part of that name alone must not
// find every record.
test("the name of the zone finds nothing by itself, and a whole name finds its records", () => {
  assert.deepEqual(found("home"), [])
  assert.deepEqual(found("nas.home.arpa"), [NAS, NAS6])
  assert.deepEqual(found("nas.home.arpa."), [NAS, NAS6])
  assert.deepEqual(found("@"), [MX])
})

test("a type keeps the records of the type, together with the text", () => {
  assert.deepEqual(found("", "A"), [NAS, PRINTER])
  assert.deepEqual(found("nas", "AAAA"), [NAS6])
})

test("the types of a zone keep their places, and count the records that the text finds", () => {
  assert.deepEqual(typeCounts(ALL, "", "home.arpa."), [
    { type: "A", count: 2 },
    { type: "AAAA", count: 1 },
    { type: "MX", count: 1 },
  ])
  assert.deepEqual(typeCounts(ALL, "printer", "home.arpa."), [
    { type: "A", count: 1 },
    { type: "AAAA", count: 0 },
    { type: "MX", count: 0 },
  ])
})
