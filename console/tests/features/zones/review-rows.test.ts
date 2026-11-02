import assert from "node:assert/strict"
import { test } from "node:test"

import { cancelStep, type CloseReason, closeStep } from "../../../lib/form-close.ts"

import {
  changeBody,
  editOfRow,
  emptyDraft,
  type RecordEdit,
  withEdit,
  withRowDialog,
  withSetTtl,
} from "../../../features/zones/records-draft.ts"
import { reviewFooter, reviewRows, shownRecord } from "../../../features/zones/review-rows.ts"

const APEX = "home.arpa."
const WWW = "www.home.arpa. 300 IN A 192.168.1.10"

test("shownRecord gives the name relative to the apex, and keeps the TTL only where the line has one", () => {
  assert.equal(shownRecord(WWW, APEX), "www 300 A 192.168.1.10")
  assert.equal(shownRecord('home.arpa. IN TXT "a  b"', APEX), '@ TXT "a  b"')
  assert.equal(
    shownRecord("mail.example.net. 60 IN MX 10 mx.example.net.", APEX),
    "mail.example.net. 60 MX 10 mx.example.net.",
  )
  assert.equal(shownRecord("broken", APEX), "broken")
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
      record: "nas.home.arpa. A 192.168.1.20",
      data: null,
      ttl: null,
    },
    {
      id: "row old.home.arpa. 300 IN A 192.168.1.9",
      verb: "zones.edit.reviewRemove",
      record: "old 300 A 192.168.1.9",
      data: null,
      ttl: null,
    },
    {
      id: "row ns.home.arpa. 300 IN A 192.168.1.2",
      verb: "zones.edit.reviewTurnOff",
      record: "ns 300 A 192.168.1.2",
      data: null,
      ttl: null,
    },
    {
      id: "row lab.home.arpa. 300 IN A 192.168.1.3",
      verb: "zones.edit.reviewTurnOn",
      record: "lab 300 A 192.168.1.3",
      data: null,
      ttl: null,
    },
    {
      id: `row ${WWW}`,
      verb: "zones.edit.reviewChange",
      record: "www 300 A 192.168.1.10",
      data: "192.168.1.11",
      ttl: null,
    },
    { id: "ttl www.home.arpa. A", verb: "zones.edit.reviewSetTtl", record: "www A", data: null, ttl: 600 },
  ])
})

test("reviewRows shows the whole name of a new record, so a name under the apex twice shows", () => {
  const add: RecordEdit = { kind: "add", line: "www.home.arpa.home.arpa. IN A 192.168.1.20" }
  assert.equal(reviewRows(withEdit(emptyDraft(), add), APEX)[0]?.record, "www.home.arpa.home.arpa. A 192.168.1.20")
})

test("the TTL of a set shows once in the review, as the body sends it, whatever rows set it", () => {
  const first = { record: WWW, off: false }
  const second = { record: "www.home.arpa. 300 IN A 192.168.1.12", off: false }
  const draft = withRowDialog(withRowDialog(emptyDraft(), first, "192.168.1.10", "600"), second, "192.168.1.13", "900")
  const rows = reviewRows(draft, APEX)
  assert.deepEqual(
    rows.map((row) => [row.verb, row.record, row.data, row.ttl]),
    [
      ["zones.edit.reviewChange", "www 300 A 192.168.1.12", "192.168.1.13", null],
      ["zones.edit.reviewSetTtl", "www A", null, 900],
    ],
  )
  assert.deepEqual(changeBody(draft).body.set_ttl, [{ owner: "www.home.arpa.", type: "A", ttl: 900 }])
})

const BY_USER: readonly CloseReason[] = ["escape-key", "outside-press", "close-press", "swipe", "close-watcher"]

test("Back of the review closes at once and keeps no armed state, and the review holds while the save sends", () => {
  const idle = reviewFooter(false)
  assert.deepEqual(idle, { edited: false, sending: false })
  assert.equal(cancelStep(idle.edited, "idle", idle.sending), "close")
  for (const reason of BY_USER) assert.equal(closeStep(reason, idle.edited, "idle", idle.sending), "close", reason)
  const sending = reviewFooter(true)
  assert.deepEqual(sending, { edited: false, sending: true })
  assert.equal(cancelStep(sending.edited, "idle", sending.sending), "hold")
  for (const reason of BY_USER) assert.equal(closeStep(reason, sending.edited, "idle", sending.sending), "hold", reason)
})
