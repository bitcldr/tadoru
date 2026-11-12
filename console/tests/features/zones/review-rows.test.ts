import assert from "node:assert/strict"
import { test } from "node:test"

import {
  changeBody,
  editOfRow,
  emptyDraft,
  type RecordEdit,
  withEdit,
  withRowDialog,
  withReplace,
  withSetTtl,
} from "../../../features/zones/records-draft.ts"
import { reviewRows, shownSet } from "../../../features/zones/review-rows.ts"

const APEX = "home.arpa."
const WWW = "www.home.arpa. 300 IN A 192.168.1.10"

// A record shows in its parts, so each part takes its label
// (03-design-system.md, "Words"). splitRecord is in view.test.ts.
const rec = (owner: string, ttl: string, type: string, data: string) => ({ owner, ttl, type, data })

test("shownSet gives the name and the type of a set, with no TTL and no data", () => {
  assert.deepEqual(shownSet({ owner: "www.home.arpa.", type: "A" }, APEX), rec("www", "", "A", ""))
})

test("reviewRows gives one row for each change, with its verb, in the order of the draft", () => {
  const edit = editOfRow(WWW, "192.168.1.11")
  assert.ok(edit)
  const edits: RecordEdit[] = [
    { kind: "add", line: "nas.home.arpa. IN A 192.168.1.20" },
    { kind: "remove", line: "old.home.arpa. 300 IN A 192.168.1.9" },
    { kind: "turnOff", line: "ns.home.arpa. 300 IN A 192.168.1.2" },
    { kind: "turnOn", line: "lab.home.arpa. 300 IN A 192.168.1.3" },
    edit,
  ]
  const rows = reviewRows(withSetTtl(edits.reduce(withEdit, emptyDraft()), WWW, "600"), APEX)
  assert.deepEqual(rows, [
    {
      id: "add nas.home.arpa. IN A 192.168.1.20",
      verb: "zones.edit.reviewAdd",
      record: rec("nas.home.arpa.", "", "A", "192.168.1.20"),
      data: null,
      ttl: null,
    },
    {
      id: "row old.home.arpa. 300 IN A 192.168.1.9",
      verb: "zones.edit.reviewRemove",
      record: rec("old", "300", "A", "192.168.1.9"),
      data: null,
      ttl: null,
    },
    {
      id: "row ns.home.arpa. 300 IN A 192.168.1.2",
      verb: "zones.edit.reviewTurnOff",
      record: rec("ns", "300", "A", "192.168.1.2"),
      data: null,
      ttl: null,
    },
    {
      id: "row lab.home.arpa. 300 IN A 192.168.1.3",
      verb: "zones.edit.reviewTurnOn",
      record: rec("lab", "300", "A", "192.168.1.3"),
      data: null,
      ttl: null,
    },
    {
      id: `row ${WWW}`,
      verb: "zones.edit.reviewChange",
      record: rec("www", "300", "A", "192.168.1.10"),
      data: "192.168.1.11",
      ttl: null,
    },
    {
      id: "ttl www.home.arpa. A",
      verb: "zones.edit.reviewSetTtl",
      record: rec("www", "", "A", ""),
      data: null,
      ttl: 600,
    },
  ])
})

test("reviewRows shows the whole name of a new record, so a name under the apex twice shows", () => {
  const add: RecordEdit = { kind: "add", line: "www.home.arpa.home.arpa. IN A 192.168.1.20" }
  assert.equal(reviewRows(withEdit(emptyDraft(), add), APEX)[0]?.record.owner, "www.home.arpa.home.arpa.")
})

test("the TTL of a set shows once in the review, as the body sends it, whatever rows set it", () => {
  const first = { record: WWW, off: false }
  const second = { record: "www.home.arpa. 300 IN A 192.168.1.12", off: false }
  const draft = withRowDialog(withRowDialog(emptyDraft(), first, "192.168.1.10", "600"), second, "192.168.1.13", "900")
  const rows = reviewRows(draft, APEX)
  assert.deepEqual(
    rows.map((row) => [row.verb, row.record, row.data, row.ttl]),
    [
      ["zones.edit.reviewChange", rec("www", "300", "A", "192.168.1.12"), "192.168.1.13", null],
      ["zones.edit.reviewSetTtl", rec("www", "", "A", ""), null, 900],
    ],
  )
  assert.deepEqual(changeBody(draft).body.set_ttl, [{ owner: "www.home.arpa.", type: "A", ttl: 900 }])
})

// The replace of a set (docs/06-serve/05-replace-and-notes.md).
const WWW2 = "www.home.arpa. 300 IN A 192.168.1.11"
const WWW_OFF = "www.home.arpa. 300 IN A 192.168.1.12"
const MAIL = "mail.home.arpa. 300 IN A 192.168.1.40"
const ADD = "www.home.arpa. 60 IN A 192.168.1.30"
const replaced = withReplace(withEdit(emptyDraft(), { kind: "add", line: ADD }), "www.home.arpa.", "A")
function read(lines: [string, boolean][], complete = true) {
  return { lines: lines.map(([record, off]) => ({ record, off })), complete }
}

test("a replace is a row after the adds, with the loaded records that leave, and none that is off", () => {
  const rows = reviewRows(
    replaced,
    APEX,
    read([
      [MAIL, false],
      [WWW, false],
      [WWW2, false],
      [WWW_OFF, true],
    ]),
  )
  assert.deepEqual(
    rows.map((row) => row.verb),
    ["zones.edit.reviewAdd", "zones.replaceSet.reviewVerb"],
  )
  assert.deepEqual(rows[1], {
    id: "replace www.home.arpa. A",
    verb: "zones.replaceSet.reviewVerb",
    record: rec("www", "", "A", ""),
    data: null,
    ttl: null,
    replace: {
      leaves: [rec("www", "300", "A", "192.168.1.10"), rec("www", "300", "A", "192.168.1.11")],
      note: null,
      more: false,
    },
  })
  assert.equal(rows[0]?.replace, undefined)
})

test("a replace says when no other record leaves, and when the set can run on to pages that are not loaded", () => {
  assert.deepEqual(reviewRows(replaced, APEX, read([[MAIL, false]]))[1]?.replace, {
    leaves: [],
    note: "none",
    more: false,
  })
  assert.deepEqual(
    reviewRows(
      replaced,
      APEX,
      read(
        [
          [MAIL, false],
          [WWW, false],
        ],
        false,
      ),
    )[1]?.replace,
    {
      leaves: [rec("www", "300", "A", "192.168.1.10")],
      note: null,
      more: true,
    },
  )
  assert.deepEqual(
    reviewRows(
      replaced,
      APEX,
      read(
        [
          [WWW, false],
          [MAIL, false],
        ],
        false,
      ),
    )[1]?.replace?.more,
    false,
  )
  assert.deepEqual(reviewRows(replaced, APEX)[1]?.replace, { leaves: [], note: "noneLoaded", more: true })
})

test("a replace whose served records stay by changes of their own says that no loaded record leaves", () => {
  const removed = withEdit(replaced, { kind: "remove", line: WWW })
  assert.deepEqual(
    reviewRows(
      removed,
      APEX,
      read([
        [MAIL, false],
        [WWW, false],
      ]),
    )[2]?.replace,
    {
      leaves: [],
      note: "noneLoaded",
      more: false,
    },
  )
  // A served record that an add names stays, and is no other record.
  const kept = withReplace(
    withEdit(emptyDraft(), { kind: "add", line: "www.home.arpa. IN A 192.168.1.10" }),
    "www.home.arpa.",
    "A",
  )
  assert.deepEqual(
    reviewRows(
      kept,
      APEX,
      read([
        [MAIL, false],
        [WWW, false],
      ]),
    )[1]?.replace,
    {
      leaves: [],
      note: "none",
      more: false,
    },
  )
})

test("each replace lists the records of its own set, after the new TTLs", () => {
  const MAIL_NEW = "mail.home.arpa. IN A 192.168.1.41"
  const two = withReplace(withEdit(replaced, { kind: "add", line: MAIL_NEW }), "mail.home.arpa.", "A")
  const draft = withSetTtl(two, "nas.home.arpa. 300 IN A 192.168.1.20", "600")
  const rows = reviewRows(
    draft,
    APEX,
    read([
      [MAIL, false],
      [WWW, false],
    ]),
  )
  assert.deepEqual(
    rows.map((row) => row.verb),
    [
      "zones.edit.reviewAdd",
      "zones.edit.reviewAdd",
      "zones.edit.reviewSetTtl",
      "zones.replaceSet.reviewVerb",
      "zones.replaceSet.reviewVerb",
    ],
  )
  assert.deepEqual(rows[3]?.replace?.leaves, [rec("www", "300", "A", "192.168.1.10")])
  assert.deepEqual(rows[4]?.replace?.leaves, [rec("mail", "300", "A", "192.168.1.40")])
})
