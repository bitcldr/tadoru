import assert from "node:assert/strict"
import { test } from "node:test"

import {
  absoluteName,
  changeBody,
  dataExample,
  editId,
  editOfProblem,
  editOfRow,
  changeCount,
  currentRow,
  dropStale,
  emptySets,
  editedData,
  editFields,
  emptyDraft,
  holdsName,
  nameHint,
  lineCount,
  MAX_RECORD_LINES,
  newRecordLine,
  newRecordParts,
  type RecordEdit,
  recordFieldErrors,
  type RecordsDraft,
  recordsSave,
  rowEdits,
  sameData,
  setOfLine,
  setTtls,
  saveBlock,
  withAdds,
  withEdit,
  withoutEdit,
  withRowDialog,
  withSetTtl,
  ttlId,
  draftTtl,
  draftTtlOfLine,
  replacedLines,
  replacedTtl,
  replacesSet,
  ttlCheck,
  replaceId,
  replaceWhole,
  ttlConflicts,
  withReplace,
} from "../../../features/zones/records-draft.ts"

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

// The record dialog labels each part of the line that the draft gets.
test("newRecordParts gives the parts of the new line, with no part for an empty TTL or empty data", () => {
  assert.deepEqual(newRecordParts(FIELDS, APEX), {
    owner: "www.home.arpa.",
    ttl: "",
    type: "A",
    data: "192.168.1.30",
  })
  assert.deepEqual(newRecordParts({ name: "@", type: "MX", ttl: " 600 ", data: "  " }, APEX), {
    owner: "home.arpa.",
    ttl: "600",
    type: "MX",
    data: "",
  })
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
  assert.deepEqual(editOfRow(WWW, " 192.168.1.11 "), {
    kind: "edit",
    old: WWW,
    line: "www.home.arpa. IN A 192.168.1.11",
  })
})

test("withSetTtl sets the TTL of the set of a row, and the TTL of the server or an empty one clears it", () => {
  const set = withSetTtl(emptyDraft(), WWW, "600")
  assert.deepEqual(set.ttls, [{ owner: "www.home.arpa.", type: "A", ttl: 600 }])
  assert.deepEqual(withSetTtl(set, "WWW.home.arpa. 300 IN A 192.168.1.12", "900").ttls, [
    { owner: "WWW.home.arpa.", type: "A", ttl: 900 },
  ])
  assert.deepEqual(withSetTtl(set, WWW, "300").ttls, [])
  assert.deepEqual(withSetTtl(set, WWW, "").ttls, [])
})

test("editOfRow gives null where the data is the same, and for a line that does not read", () => {
  assert.equal(editOfRow(WWW, "192.168.1.10"), null)
  assert.equal(editOfRow("broken", "192.168.1.10"), null)
})

test("withEdit puts a second edit of a row in place of the first, and a new record comes once", () => {
  const add: RecordEdit = { kind: "add", line: "x.home.arpa. IN A 192.168.1.5" }
  const result = draft({ kind: "turnOff", line: WWW }, add, { kind: "remove", line: WWW }, add)
  assert.deepEqual(result.edits, [{ kind: "remove", line: WWW }, add])
})

test("withoutEdit removes the edit of that id, and rowEdits finds each row by its line", () => {
  const edit = editOfRow(WWW, "192.168.1.11")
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

test("changeBody sends an edit as a removal and an add, then the TTL of each set, and leaves out the empty lists", () => {
  const edit = editOfRow(WWW, "192.168.1.11")
  assert.ok(edit)
  const changes = withSetTtl(draft({ kind: "remove", line: OLD }, edit, { kind: "turnOff", line: NAS }), WWW, "600")
  const { body, origins } = changeBody(changes)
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
    { list: "set_ttl", index: 0, id: "ttl www.home.arpa. A" },
  ])
  assert.equal(changeCount(changes), 4)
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

test("editedData gives the new data with its spaces", () => {
  const edit = editOfRow('txt.home.arpa. 300 IN TXT "a"', '"hello  world"')
  assert.ok(edit?.kind === "edit")
  assert.equal(editedData(edit), '"hello  world"')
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

test("the Edit dialog of a record that is off changes nothing", () => {
  const off = { record: WWW, off: true }
  assert.deepEqual(withRowDialog(emptyDraft(), off, "192.168.1.11", "600"), emptyDraft())
})

test("a second edit of a row starts from the first, and keeps both changes", () => {
  const row = { record: WWW, off: false }
  const one = withRowDialog(emptyDraft(), row, "192.168.1.11", "600")
  const fields = editFields(WWW, APEX, rowEdits(one).get(WWW), setTtls(one).get("www.home.arpa. A"))
  assert.deepEqual(fields, { name: "www", type: "A", ttl: "600", data: "192.168.1.11" })
  const two = withRowDialog(one, row, "192.168.1.12", fields.ttl)
  assert.deepEqual(two.edits, [{ kind: "edit", old: WWW, line: "www.home.arpa. IN A 192.168.1.12" }])
  assert.deepEqual(two.ttls, [{ owner: "www.home.arpa.", type: "A", ttl: 600 }])
  assert.deepEqual(withRowDialog(two, row, "192.168.1.10", "600").edits, [])
})

test("editFields shows the new TTL of the set, else the TTL of the server", () => {
  assert.equal(editFields(WWW, APEX, undefined, 900).ttl, "900")
  assert.equal(editFields(WWW, APEX, undefined, undefined).ttl, "300")
})

test("the TTL of a set stays its own change through the edits of the other rows of the set", () => {
  const first = { record: WWW, off: false }
  const second = { record: "www.home.arpa. 300 IN A 192.168.1.12", off: false }
  // Row 1 sets the TTL of the set to 600.
  const e1 = withRowDialog(emptyDraft(), first, "192.168.1.10", "600")
  assert.deepEqual(e1.edits, [])
  // Row 2 gets new data through a dialog that editFields fills.
  const fields = editFields(second.record, APEX, undefined, setTtls(e1).get(setOfLine(second.record) ?? ""))
  assert.equal(fields.ttl, "600")
  const e2 = withRowDialog(e1, second, "192.168.1.13", fields.ttl)
  assert.equal(changeCount(e2), 2)
  assert.deepEqual(e2.ttls, [{ owner: "www.home.arpa.", type: "A", ttl: 600 }])
  // Undo of row 2 keeps the TTL of the set.
  assert.deepEqual(withoutEdit(e2, `row ${second.record}`).ttls, e2.ttls)
  // A removal of row 1 keeps it too.
  assert.deepEqual(withEdit(e2, { kind: "remove", line: WWW }).ttls, e2.ttls)
  // The TTL of the server, typed on row 2, clears it.
  assert.deepEqual(withRowDialog(e2, second, "192.168.1.13", "300").ttls, [])
  // Undo of the set removes the TTL alone.
  assert.deepEqual(withoutEdit(e2, ttlId("www.home.arpa. A")).edits, e2.edits)
  assert.deepEqual(withoutEdit(e2, ttlId("www.home.arpa. A")).ttls, [])
  // The body sends one set_ttl for the set.
  assert.deepEqual(changeBody(e2).body.set_ttl, [{ owner: "www.home.arpa.", type: "A", ttl: 600 }])
})

test("nameHint names the doubled name of a name that ends with the apex and has no final dot", () => {
  // The sentence of the note gives the final dot, so the name has none.
  assert.deepEqual(nameHint("www.home.arpa", APEX), {
    key: "zones.form.nameDoubled",
    values: { name: "www.home.arpa.home.arpa" },
  })
  assert.equal(nameHint(" Home.Arpa ", APEX)?.values.name, "Home.Arpa.home.arpa")
  assert.equal(nameHint("www.home.arpa", "home.arpa")?.values.name, "www.home.arpa.home.arpa")
  assert.equal(nameHint("www.home.arpa.", APEX), null)
  assert.equal(nameHint("www", APEX), null)
  assert.equal(nameHint("@", APEX), null)
  assert.equal(nameHint("myhome.arpa", APEX), null)
})

test("sameData compares names without case and addresses in their canonical form", () => {
  assert.equal(sameData("CNAME", "NAS.home.arpa.", "nas.home.arpa."), true)
  assert.equal(sameData("MX", "10  MX.home.arpa.", "10 mx.home.arpa."), true)
  assert.equal(sameData("A", "192.168.001.010", "192.168.1.10"), true)
  assert.equal(sameData("AAAA", "2001:DB8:0:0::10", "2001:db8::10"), true)
  assert.equal(sameData("AAAA", "2001:db8::11", "2001:db8::10"), false)
  assert.equal(sameData("TXT", '"Hello"', '"hello"'), false)
  assert.equal(editOfRow("files.home.arpa. 300 IN CNAME nas.home.arpa.", "NAS.home.arpa."), null)
})

const WWW2 = "www.home.arpa. 300 IN A 192.168.1.12"
const SET = "www.home.arpa. A"
function read(lines: [string, boolean][], complete = true) {
  return { lines: lines.map(([record, off]) => ({ record, off })), complete }
}

test("saveBlock blocks a new TTL where no record of a fully read set stays served", () => {
  const ttl = withSetTtl(emptyDraft(), WWW, "600")
  const removed = withEdit(ttl, { kind: "remove", line: WWW })
  assert.deepEqual(emptySets(removed, read([[WWW, false]])), [SET])
  assert.equal(saveBlock(removed, TAG, read([[WWW, false]])), "emptySet")
  const turnedOff = withEdit(ttl, { kind: "turnOff", line: WWW })
  assert.equal(saveBlock(turnedOff, TAG, read([[WWW, false]])), "emptySet")
  // A set with two rows where one stays can take the TTL.
  assert.equal(
    saveBlock(
      removed,
      TAG,
      read([
        [WWW, false],
        [WWW2, false],
      ]),
    ),
    null,
  )
  // A record of the set that the draft turns on, or adds, keeps the set.
  const on = withEdit(removed, { kind: "turnOn", line: WWW2 })
  assert.equal(
    saveBlock(
      on,
      TAG,
      read([
        [WWW, false],
        [WWW2, true],
      ]),
    ),
    null,
  )
  const added = withEdit(removed, { kind: "add", line: "www.home.arpa. IN A 192.168.1.30" })
  assert.equal(saveBlock(added, TAG, read([[WWW, false]])), null)
  // A set that can run past the loaded page does not block.
  assert.equal(saveBlock(removed, TAG, read([[WWW, false]], false)), null)
  assert.equal(saveBlock(removed, TAG, null), null)
})

test("dropStale drops edits of rows now off, and, after a full read, a TTL whose set serves nothing", () => {
  const edit = editOfRow(NAS, "192.168.1.21")
  assert.ok(edit)
  const changes = withSetTtl(withEdit(emptyDraft(), edit), WWW, "600")
  const full = dropStale(
    changes,
    read([
      [NAS, true],
      [WWW, true],
    ]),
  )
  assert.deepEqual(full.dropped, [
    { kind: "edit", line: NAS },
    { kind: "ttl", set: { owner: "www.home.arpa.", type: "A", ttl: 600 } },
  ])
  assert.deepEqual(full.draft.edits, [])
  assert.deepEqual(full.draft.ttls, [])
  // A read that can miss rows keeps the TTL.
  assert.deepEqual(
    dropStale(
      changes,
      read(
        [
          [NAS, true],
          [WWW, true],
        ],
        false,
      ),
    ).draft.ttls,
    changes.ttls,
  )
  // Nothing to drop gives the same draft.
  assert.equal(
    dropStale(
      changes,
      read([
        [NAS, false],
        [WWW, false],
      ]),
    ).draft,
    changes,
  )
})

test("recordFieldErrors names the new TTL of the set where an add types another one", () => {
  const fields = { name: "www", type: "A", ttl: "300", data: "192.168.1.30" }
  assert.deepEqual(recordFieldErrors(fields, true, 600).ttl, { key: "zones.form.ttlSet", values: { ttl: 600 } })
  assert.deepEqual(recordFieldErrors({ ...fields, ttl: "600" }, true, 600), {})
  assert.deepEqual(recordFieldErrors({ ...fields, ttl: "" }, true, 600), {})
  assert.deepEqual(recordFieldErrors(fields, true, undefined), {})
})

test("an Edit that changes nothing gives the same draft, so the body and the key stay", () => {
  const row = { record: WWW, off: false }
  const changes = withRowDialog(
    withSetTtl(draft({ kind: "remove", line: OLD }), NAS, "900"),
    row,
    "192.168.1.11",
    "600",
  )
  const save = recordsSave(changes, TAG, fill(4))
  assert.ok(save)
  const again = withRowDialog(save.draft, row, "192.168.1.11", "600")
  assert.equal(again, save.draft)
  assert.deepEqual(changeBody(again).body, save.body)
  assert.equal(recordsSave(again, TAG, fill(5))?.key, save.key)
  // A new TTL of a set keeps its place among the entries.
  const moved = withSetTtl(changes, NAS, "950")
  assert.deepEqual(
    moved.ttls.map((entry) => entry.ttl),
    [950, 600],
  )
  // A second edit of a row keeps its place among the edits.
  const second = withRowDialog(changes, row, "192.168.1.15", "600")
  assert.deepEqual(second.edits.map(editId), changes.edits.map(editId))
})

test("currentRow takes the off state of the latest read, so the dialog of a row turned off since changes nothing", () => {
  const row = { record: WWW, off: false }
  const now = currentRow(read([[WWW, true]]), row)
  assert.deepEqual(now, { record: WWW, off: true })
  assert.deepEqual(withRowDialog(emptyDraft(), now, "192.168.1.11", "600"), emptyDraft())
  assert.equal(currentRow(null, row), row)
  assert.equal(currentRow(read([[NAS, true]]), row), row)
})

test("saveBlock counts lines: 501 edits of data are 1002 lines, past one request", () => {
  const edits = Array.from({ length: 501 }, (_, index) => {
    const edit = editOfRow(`h${index}.home.arpa. 300 IN A 192.0.2.1`, "192.0.2.2")
    assert.ok(edit)
    return edit
  })
  assert.equal(saveBlock(draft(...edits), TAG), "tooMany")
  assert.equal(saveBlock(draft(...edits.slice(1)), TAG), null)
})

// The replace of a set (docs/06-serve/05-replace-and-notes.md, ADR-074).
const NEW = "www.home.arpa. IN A 192.168.1.30"
const NEW_TTL = "www.home.arpa. 60 IN A 192.168.1.31"
const WWW_OFF = "www.home.arpa. 300 IN A 192.168.1.13"
const MAIL = "mail.home.arpa. 300 IN A 192.168.1.40"

// "Add record" with the box: the add, then the replace of its set.
function replaced(base: RecordsDraft, line: string): RecordsDraft {
  return withReplace(withEdit(base, { kind: "add", line }), "www.home.arpa.", "A")
}

test("an add with the box gives the add and one replace, and a second add to the set no second replace", () => {
  const one = replaced(emptyDraft(), NEW)
  assert.deepEqual(one.replaces, [{ owner: "www.home.arpa.", type: "A" }])
  assert.equal(changeCount(one), 2)
  const two = replaced(one, NEW_TTL)
  assert.deepEqual(two.replaces, one.replaces)
  assert.equal(withReplace(two, "WWW.home.arpa.", "a"), two)
  assert.equal(withReplace(emptyDraft(), "www.home.arpa.", "A").replaces.length, 0)
  assert.equal(changeCount(two), 3)
})

test("Undo of the last add of a set drops its replace, and Undo of one of two adds keeps it", () => {
  const two = replaced(replaced(emptyDraft(), NEW), NEW_TTL)
  const one = withoutEdit(two, `add ${NEW}`)
  assert.deepEqual(one.replaces, two.replaces)
  assert.deepEqual(withoutEdit(one, `add ${NEW_TTL}`).replaces, [])
})

test("Undo of a replace keeps its adds, which become plain adds", () => {
  const two = replaced(emptyDraft(), NEW)
  const plain = withoutEdit(two, replaceId(SET))
  assert.deepEqual(plain.replaces, [])
  assert.deepEqual(plain.edits, [{ kind: "add", line: NEW }])
})

test("an edit of a row never keeps a replace", () => {
  const edit = editOfRow(WWW, "192.168.1.11")
  assert.ok(edit)
  const both = withEdit(replaced(emptyDraft(), NEW), edit)
  assert.deepEqual(withoutEdit(both, `add ${NEW}`).replaces, [])
})

test("replacedLines leaves out a row that is off, a row with its own change, and a row that an add names", () => {
  const lines = read([
    [WWW, false],
    [WWW2, false],
    [WWW_OFF, true],
    ["www.home.arpa. 300 IN A 192.168.1.14", false],
    ["www.home.arpa. 300 IN AAAA 2001:db8::1", false],
    [MAIL, false],
  ])
  // The add names the row of 192.168.1.14, with its owner in other letters.
  const base = replaced(emptyDraft(), "WWW.home.arpa. IN A 192.168.1.14")
  const changes = withEdit(base, { kind: "turnOff", line: WWW2 })
  assert.deepEqual(
    replacedLines(changes, lines).map((line) => line.record),
    [WWW],
  )
  assert.deepEqual(replacedLines(emptyDraft(), lines), [])
  assert.deepEqual(replacedLines(changes, null), [])
})

test("replacedLines keeps a row that the new data of an edit names", () => {
  const edit = editOfRow(WWW2, "192.168.1.10")
  assert.ok(edit)
  const changes = withEdit(replaced(emptyDraft(), NEW), edit)
  assert.deepEqual(
    replacedLines(
      changes,
      read([
        [WWW, false],
        [WWW2, false],
      ]),
    ),
    [],
  )
})

test("replaceWhole holds for a complete read, and for a set that another set follows", () => {
  assert.equal(replaceWhole(read([[MAIL, false]]), SET), true)
  assert.equal(
    replaceWhole(
      read(
        [
          [WWW, false],
          [MAIL, false],
        ],
        false,
      ),
      SET,
    ),
    true,
  )
  assert.equal(
    replaceWhole(
      read(
        [
          [MAIL, false],
          [WWW, false],
        ],
        false,
      ),
      SET,
    ),
    false,
  )
  assert.equal(replaceWhole(read([[MAIL, false]], false), SET), false)
  assert.equal(replaceWhole(read([], false), SET), false)
})

test("changeBody sends replace after set_ttl, and a refusal at a replace finds its entry", () => {
  const ttl = withSetTtl(draft({ kind: "add", line: "mail.home.arpa. IN A 192.168.1.41" }), MAIL, "600")
  const changes = withReplace(
    withReplace(withEdit(ttl, { kind: "add", line: NEW }), "mail.home.arpa.", "A"),
    "www.home.arpa.",
    "A",
  )
  const { body, origins } = changeBody(changes)
  assert.deepEqual(body.replace, [
    { owner: "mail.home.arpa.", type: "A" },
    { owner: "www.home.arpa.", type: "A" },
  ])
  assert.deepEqual(origins.slice(-3), [
    { list: "set_ttl", index: 0, id: "ttl mail.home.arpa. A" },
    { list: "replace", index: 0, id: replaceId("mail.home.arpa. A") },
    { list: "replace", index: 1, id: replaceId(SET) },
  ])
  const problem = { type: "/problems/named-twice", title: "t", status: 422, detail: "d", list: "replace", index: 1 }
  assert.equal(editOfProblem(origins, problem), replaceId(SET))
  assert.equal(changeBody(emptyDraft()).body.replace, undefined)
})

test("lineCount counts the seven lists, so 999 adds and 2 replaces block the save", () => {
  assert.equal(
    lineCount({ replace: [{ owner: "a.", type: "A" }], notes: [{ record: "a. IN A 192.0.2.1", comment: "x" }] }),
    2,
  )
  let many = emptyDraft()
  for (let at = 0; at < 999; at++) many = withEdit(many, { kind: "add", line: `h${at}.home.arpa. IN A 192.0.2.1` })
  const plus = withReplace(withReplace(many, "h0.home.arpa.", "A"), "h1.home.arpa.", "A")
  assert.equal(saveBlock(withReplace(many, "h0.home.arpa.", "A"), TAG), null)
  assert.equal(saveBlock(plus, TAG), "tooMany")
})

test("draftTtl gives the new TTL of a set, else the stated TTL of an add of a replaced set, else nothing", () => {
  assert.equal(draftTtl(withSetTtl(emptyDraft(), WWW, "600"), "www.home.arpa.", "A"), 600)
  const plain = draft({ kind: "add", line: NEW_TTL })
  assert.equal(draftTtl(plain, "www.home.arpa.", "A"), undefined)
  const both = replaced(replaced(emptyDraft(), NEW), NEW_TTL)
  assert.equal(draftTtl(both, "WWW.home.arpa.", "a"), 60)
  assert.equal(draftTtl(replaced(emptyDraft(), NEW), "www.home.arpa.", "A"), undefined)
  assert.equal(draftTtl(withSetTtl(both, WWW, "600"), "www.home.arpa.", "A"), 600)
})

test("ttlConflicts gives each plain add whose TTL differs from the new TTL of its set, else from a loaded row of it", () => {
  const lines = read(
    [
      [WWW, false],
      [MAIL, false],
    ],
    false,
  )
  const after = withoutEdit(replaced(emptyDraft(), NEW_TTL), replaceId(SET))
  assert.deepEqual(ttlConflicts(after, lines), [`add ${NEW_TTL}`])
  assert.deepEqual(ttlConflicts(replaced(emptyDraft(), NEW_TTL), lines), [])
  assert.deepEqual(ttlConflicts(draft({ kind: "add", line: NEW }), lines), [])
  assert.deepEqual(ttlConflicts(draft({ kind: "add", line: "www.home.arpa. 300 IN A 192.168.1.31" }), lines), [])
  assert.deepEqual(ttlConflicts(after, read([[MAIL, false]], false)), [])
  // The server judges the TTL that the zone served before the request, so a
  // removed or turned off row still counts.
  assert.deepEqual(ttlConflicts(withEdit(after, { kind: "remove", line: WWW }), lines), [`add ${NEW_TTL}`])
  assert.deepEqual(ttlConflicts(withEdit(after, { kind: "turnOff", line: WWW }), lines), [`add ${NEW_TTL}`])
  // A new TTL of the set is the TTL that the add must have.
  const retimed = withSetTtl(draft({ kind: "add", line: NEW_TTL }), WWW, "600")
  assert.deepEqual(ttlConflicts(retimed, lines), [`add ${NEW_TTL}`])
  assert.deepEqual(ttlConflicts(retimed, read([[MAIL, false]], false)), [`add ${NEW_TTL}`])
  assert.deepEqual(ttlConflicts(withSetTtl(after, WWW, "60"), lines), [])
  assert.deepEqual(ttlConflicts(after, null), [])
  // A plain add that never had a replace gets the same line.
  assert.deepEqual(ttlConflicts(draft({ kind: "add", line: NEW_TTL }), lines), [`add ${NEW_TTL}`])
})

test("ttlCheck holds each TTL that a request states for one set to one value, replaced or not", () => {
  const OWNER = "www.home.arpa."
  const both = replaced(emptyDraft(), NEW_TTL)
  assert.equal(ttlCheck(both, OWNER, "A", null, "300"), 60)
  assert.equal(ttlCheck(both, OWNER, "A", WWW, "120"), 60)
  assert.equal(ttlCheck(replaced(emptyDraft(), NEW), OWNER, "A", WWW, "120"), undefined)
  // A plain add at 60: an add with the box, an add without it, and an Edit
  // of a row of the set that sends a new TTL all take 60.
  const plain = draft({ kind: "add", line: NEW_TTL })
  assert.equal(ttlCheck(plain, OWNER, "A", null, "300"), 60)
  assert.equal(ttlCheck(plain, OWNER, "A", WWW, "120"), 60)
  // An Edit that keeps the TTL of the row, or leaves it empty, sends no new
  // TTL, so any TTL goes.
  assert.equal(ttlCheck(plain, OWNER, "A", WWW, "300"), undefined)
  assert.equal(ttlCheck(plain, OWNER, "A", WWW, " "), undefined)
  // A new TTL of 600, then an add at 600, then the replace: an Edit is held
  // to the 600 of the add, and so is an add.
  const entry = withSetTtl(emptyDraft(), WWW, "600")
  const reached = withReplace(
    withEdit(entry, { kind: "add", line: "www.home.arpa. 600 IN A 192.168.1.31" }),
    OWNER,
    "A",
  )
  assert.equal(ttlCheck(reached, OWNER, "A", WWW, "120"), 600)
  assert.equal(ttlCheck(reached, OWNER, "A", null, "120"), 600)
  assert.equal(ttlCheck(entry, OWNER, "A", null, "120"), 600)
  assert.equal(ttlCheck(entry, OWNER, "A", WWW, "120"), undefined)
  assert.equal(ttlCheck(emptyDraft(), OWNER, "A", null, "120"), undefined)
  assert.equal(
    recordFieldErrors({ ...FIELDS, ttl: "120" }, false, ttlCheck(reached, OWNER, "A", WWW, "120"))?.ttl?.key,
    "zones.form.ttlSet",
  )
})

test("replacedTtl and replacesSet know a replaced set, whatever the case of its owner", () => {
  const both = replaced(emptyDraft(), NEW_TTL)
  assert.equal(replacedTtl(both, "WWW.home.arpa.", "a"), 60)
  assert.equal(replacesSet(both, "WWW.home.arpa.", "a"), true)
  assert.equal(replacesSet(both, "mail.home.arpa.", "A"), false)
  assert.equal(replacedTtl(draft({ kind: "add", line: NEW_TTL }), "www.home.arpa.", "A"), undefined)
})

test("Edit of a row of a replaced set opens with the TTL of its adds, and keeping it adds no new TTL", () => {
  const both = replaced(emptyDraft(), NEW_TTL)
  assert.equal(draftTtlOfLine(both, WWW), 60)
  assert.equal(draftTtlOfLine(emptyDraft(), WWW), undefined)
  assert.equal(draftTtlOfLine(emptyDraft(), "not a line"), undefined)
  assert.deepEqual(withSetTtl(both, WWW, "60").ttls, [])
  assert.deepEqual(withSetTtl(both, WWW, "120").ttls, [{ owner: "www.home.arpa.", type: "A", ttl: 120 }])
})

test("withAdds adds each handed line once, after the edits of the draft", () => {
  const removal: RecordEdit = { kind: "remove", line: "old.home.arpa. 300 IN A 192.0.2.9" }
  const start = withEdit(emptyDraft(), removal)
  const lines = ["www.home.arpa. 300 IN A 192.0.2.80", "www.home.arpa. 300 IN A 192.0.2.81"]
  const draft = withAdds(start, lines)
  assert.deepEqual(draft.edits, [removal, ...lines.map((line): RecordEdit => ({ kind: "add", line }))])
  assert.equal(withAdds(draft, lines), draft)
  assert.deepEqual(withAdds(draft, [lines[1] ?? "", "mail.home.arpa. 300 IN A 192.0.2.25"]).edits.length, 4)
})
