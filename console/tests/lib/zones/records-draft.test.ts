import assert from "node:assert/strict"
import { test } from "node:test"

import {
  absoluteName,
  changeBody,
  dataExample,
  editId,
  editOfProblem,
  editOfRow,
  editedParts,
  emptyDraft,
  holdsName,
  lineCount,
  MAX_RECORD_LINES,
  newRecordLine,
  type RecordEdit,
  recordFieldErrors,
  type RecordsDraft,
  recordsSave,
  rowEdits,
  saveBlock,
  withEdit,
  withoutEdit,
} from "../../../lib/zones/records-draft.ts"

const APEX = "home.arpa."
const WWW = "www.home.arpa. 300 IN A 192.168.1.10"
const NAS = "nas.home.arpa. 300 IN A 192.168.1.20"
const OLD = "old.home.arpa. 300 IN A 192.168.1.9"
const TAG = '"0c32f53fd4aed9a5850da91b1694746d"'
const FIELDS = { name: "www", type: "A", ttl: "", data: "192.168.1.30" }

// Fills the bytes with one value, so a test knows the key.
const fill = (value: number) => (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(value)

function draft(...edits: RecordEdit[]): RecordsDraft {
  return edits.reduce(withEdit, emptyDraft())
}

test("absoluteName gives the apex for @, keeps a name with a final dot, and puts any other under the apex", () => {
  assert.equal(absoluteName("@", APEX), "home.arpa.")
  assert.equal(absoluteName(" www ", APEX), "www.home.arpa.")
  assert.equal(absoluteName("mail.example.net.", APEX), "mail.example.net.")
  assert.equal(absoluteName("www", "home.arpa"), "www.home.arpa.")
})

test("newRecordLine leaves out an empty TTL, and keeps a TTL that the user gave", () => {
  assert.equal(newRecordLine(FIELDS, APEX), "www.home.arpa. IN A 192.168.1.30")
  assert.equal(newRecordLine({ ...FIELDS, name: "@", ttl: "600" }, APEX), "home.arpa. 600 IN A 192.168.1.30")
  const txt = { name: "txt", type: "TXT", ttl: "", data: ' "hello  world" ' }
  assert.equal(newRecordLine(txt, APEX), 'txt.home.arpa. IN TXT "hello  world"')
})

test("recordFieldErrors gives nothing for good fields", () => {
  assert.deepEqual(recordFieldErrors(FIELDS), {})
  assert.deepEqual(recordFieldErrors({ ...FIELDS, ttl: "2147483647" }), {})
  assert.deepEqual(recordFieldErrors({ name: "mail", type: "MX", ttl: "", data: "10 mx.home.arpa." }), {})
  assert.deepEqual(recordFieldErrors({ name: "_sip._udp", type: "SRV", ttl: "", data: "0 5 5060 sip.home.arpa." }), {})
})

test("recordFieldErrors names an empty name, a name with a space, a bad TTL and empty data", () => {
  const key = (errors: ReturnType<typeof recordFieldErrors>) =>
    Object.fromEntries(Object.entries(errors).map(([field, phrase]) => [field, phrase?.key]))
  assert.deepEqual(key(recordFieldErrors({ name: " ", type: "A", ttl: "-1", data: "" })), {
    name: "zones.form.nameEmpty",
    ttl: "zones.form.ttlNumber",
    data: "zones.form.dataEmpty",
  })
  assert.deepEqual(key(recordFieldErrors({ ...FIELDS, name: "a b", ttl: "2147483648" })), {
    name: "zones.form.nameSpace",
    ttl: "zones.form.ttlNumber",
  })
  assert.deepEqual(key(recordFieldErrors({ ...FIELDS, ttl: "1h" })), { ttl: "zones.form.ttlNumber" })
})

test("recordFieldErrors names a name in the data with no final dot, by the type", () => {
  for (const [type, data] of [
    ["CNAME", "nas"],
    ["NS", "ns.home.arpa"],
    ["PTR", "nas.home.arpa"],
    ["DNAME", "home.arpa"],
    ["MX", "10 mx"],
    ["SRV", "0 5 5060 sip"],
  ] as const) {
    assert.equal(recordFieldErrors({ ...FIELDS, type, data }).data?.key, "zones.form.dataName", type)
  }
  assert.deepEqual(recordFieldErrors({ ...FIELDS, type: "TXT", data: '"nas"' }), {})
})

test("recordFieldErrors does not check the name in the Edit dialog", () => {
  assert.deepEqual(recordFieldErrors({ ...FIELDS, name: "" }, false), {})
})

test("editOfRow keeps the name, the class and the type, and leaves out the TTL of the new line", () => {
  assert.deepEqual(editOfRow(WWW, " 192.168.1.11 ", "300"), {
    kind: "edit",
    old: WWW,
    line: "www.home.arpa. IN A 192.168.1.11",
    ttl: null,
  })
})

test("editOfRow sets the TTL of the set alone where only the TTL changed", () => {
  assert.deepEqual(editOfRow(WWW, "192.168.1.10", "600"), {
    kind: "edit",
    old: WWW,
    line: null,
    ttl: { owner: "www.home.arpa.", type: "A", ttl: 600 },
  })
})

test("editOfRow gives null where nothing changed, also for an empty TTL, and for a line that does not read", () => {
  assert.equal(editOfRow(WWW, "192.168.1.10", "300"), null)
  assert.equal(editOfRow(WWW, "192.168.1.10", ""), null)
  assert.equal(editOfRow("broken", "192.168.1.10", "300"), null)
})

test("withEdit puts a second edit of a row in place of the first, and a new record comes once", () => {
  const add: RecordEdit = { kind: "add", line: "x.home.arpa. IN A 192.168.1.5" }
  const result = draft({ kind: "turnOff", line: WWW }, add, { kind: "remove", line: WWW }, add)
  assert.deepEqual(result.edits, [{ kind: "remove", line: WWW }, add])
})

test("withoutEdit removes the edit of that id, and rowEdits finds each row by its line", () => {
  const edit = editOfRow(WWW, "192.168.1.11", "300")
  assert.ok(edit)
  const result = draft(edit, { kind: "turnOn", line: NAS }, { kind: "add", line: "x.home.arpa. IN A 192.168.1.5" })
  const rows = rowEdits(result)
  assert.deepEqual([...rows.keys()], [WWW, NAS])
  assert.equal(rows.get(WWW), edit)
  assert.deepEqual(withoutEdit(result, editId(edit)).edits.map(editId), [
    `row ${NAS}`,
    "add x.home.arpa. IN A 192.168.1.5",
  ])
})

test("changeBody sends an edit as a removal and an add, and leaves out the empty lists", () => {
  const edit = editOfRow(WWW, "192.168.1.11", "600")
  assert.ok(edit)
  const { body, origins } = changeBody(draft({ kind: "remove", line: OLD }, edit, { kind: "turnOff", line: NAS }))
  assert.deepEqual(body, {
    add: ["www.home.arpa. IN A 192.168.1.11"],
    remove: [OLD, WWW],
    turn_off: [NAS],
    set_ttl: [{ owner: "www.home.arpa.", type: "A", ttl: 600 }],
  })
  assert.deepEqual(origins, [
    { list: "remove", index: 0, id: `row ${OLD}` },
    { list: "remove", index: 1, id: `row ${WWW}` },
    { list: "add", index: 0, id: `row ${WWW}` },
    { list: "turn_off", index: 0, id: `row ${NAS}` },
    { list: "set_ttl", index: 0, id: `row ${WWW}` },
  ])
})

test("changeBody sends the TTL of one set once, with the TTL of the later edit", () => {
  const first = editOfRow(WWW, "192.168.1.10", "600")
  const second = editOfRow("WWW.home.arpa. 300 IN A 192.168.1.12", "192.168.1.12", "900")
  assert.ok(first && second)
  const { body, origins } = changeBody(draft(first, second))
  assert.deepEqual(body, { set_ttl: [{ owner: "WWW.home.arpa.", type: "A", ttl: 900 }] })
  assert.deepEqual(origins, [{ list: "set_ttl", index: 0, id: "row WWW.home.arpa. 300 IN A 192.168.1.12" }])
})

test("lineCount counts every line and every set_ttl item", () => {
  assert.equal(lineCount({}), 0)
  assert.equal(
    lineCount({ add: ["a"], remove: ["b", "c"], turn_on: ["d"], set_ttl: [{ owner: "e.", type: "A", ttl: 1 }] }),
    5,
  )
})

test("editOfProblem finds the change of the list and the index of the problem", () => {
  const { origins } = changeBody(draft({ kind: "remove", line: OLD }, { kind: "turnOff", line: NAS }))
  const problem = { type: "/problems/absent", title: "Absent", status: 422 }
  assert.equal(editOfProblem(origins, { ...problem, list: "turn_off", index: 0 }), `row ${NAS}`)
  assert.equal(editOfProblem(origins, { ...problem, list: "add", index: 0 }), null)
  assert.equal(editOfProblem(origins, problem), null)
})

test("recordsSave keeps the key of the pending save while the body stays, and takes a new one after an edit", () => {
  const first = recordsSave(draft({ kind: "remove", line: OLD }), TAG, fill(1))
  assert.ok(first)
  assert.equal(first.key, "01".repeat(16))
  assert.equal(first.etag, TAG)
  assert.deepEqual(first.draft.pending, { key: first.key, body: { remove: [OLD] } })
  const again = recordsSave(first.draft, TAG, fill(2))
  assert.equal(again?.key, first.key)
  const changed = recordsSave(withEdit(first.draft, { kind: "turnOff", line: NAS }), TAG, fill(3))
  assert.equal(changed?.key, "03".repeat(16))
})

test("recordsSave gives null with no tag, with no change, and past one request", () => {
  const one = draft({ kind: "remove", line: OLD })
  assert.equal(recordsSave(one, undefined), null)
  assert.equal(recordsSave(one, ""), null)
  assert.equal(recordsSave(emptyDraft(), TAG), null)
  const many = Array.from({ length: MAX_RECORD_LINES + 1 }, (_, index): RecordEdit => ({
    kind: "add",
    line: `h${index}.home.arpa. IN A 192.0.2.1`,
  }))
  assert.equal(recordsSave(draft(...many), TAG), null)
  assert.ok(recordsSave(draft(...many.slice(1)), TAG))
})

test("dataExample puts a name under the apex, and gives null for a type with no example", () => {
  assert.equal(dataExample("A", APEX), "192.168.1.10")
  assert.equal(dataExample("MX", "home.arpa"), "10 mail.home.arpa.")
  assert.equal(dataExample("DHCID", APEX), null)
  assert.equal(holdsName("SRV"), true)
  assert.equal(holdsName("TXT"), false)
})

test("editedParts gives the new data with its spaces, and the new TTL of the set", () => {
  const data = editOfRow('txt.home.arpa. 300 IN TXT "a"', '"hello  world"', "600")
  assert.ok(data?.kind === "edit")
  assert.deepEqual(editedParts(data), { data: '"hello  world"', ttl: 600 })
  const ttl = editOfRow(WWW, "192.168.1.10", "900")
  assert.ok(ttl?.kind === "edit")
  assert.deepEqual(editedParts(ttl), { data: null, ttl: 900 })
})

test("saveBlock says why a draft cannot save", () => {
  const one = draft({ kind: "remove", line: OLD })
  assert.equal(saveBlock(emptyDraft(), TAG), "empty")
  assert.equal(saveBlock(one, undefined), "noTag")
  assert.equal(saveBlock(one, ""), "noTag")
  assert.equal(saveBlock(one, TAG), null)
  const many = Array.from({ length: MAX_RECORD_LINES + 1 }, (_, index): RecordEdit => ({
    kind: "add",
    line: `h${index}.home.arpa. IN A 192.0.2.1`,
  }))
  assert.equal(saveBlock(draft(...many), TAG), "tooMany")
})
