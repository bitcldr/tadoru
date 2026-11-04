import assert from "node:assert/strict"
import { test } from "node:test"

import {
  changeBody,
  editOfRow,
  emptyDraft,
  type RecordEdit,
  withEdit,
  withRowDialog,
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
