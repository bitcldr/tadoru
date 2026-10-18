import assert from "node:assert/strict"
import { test } from "node:test"

import { changesOf, editDraft, newDraft } from "../../../lib/settings/draft.ts"
import {
  afterRead,
  canSave,
  changeCount,
  historyHref,
  otherSettings,
  reviewShape,
  savedPhrase,
  stillStoredPhrase,
} from "../../../lib/settings/form.ts"

const ANSWER = {
  resolution: "forward",
  forwarders: ["1.1.1.1"],
  max_retries: 2,
  root_hints: null,
  zones: { retry: 900, serial: "increment" },
}

test("the first read gives a draft of the flat answer with no edits", () => {
  const read = afterRead(null, ANSWER, '"41"')
  assert.deepEqual(read.draft, {
    base: {
      resolution: "forward",
      forwarders: ["1.1.1.1"],
      max_retries: 2,
      root_hints: null,
      "zones.retry": 900,
      "zones.serial": "increment",
    },
    etag: '"41"',
    edits: {},
    pending: null,
  })
  assert.deepEqual(read.conflicts, [])
  assert.equal(read.toast, null)
})

test("a read again with no edits only replaces the base, with no toast", () => {
  const first = afterRead(null, ANSWER, '"41"').draft
  const read = afterRead(first, { ...ANSWER, max_retries: 5 }, '"43"')
  assert.equal(read.draft.base.max_retries, 5)
  assert.equal(read.draft.etag, '"43"')
  assert.deepEqual(read.draft.edits, {})
  assert.equal(read.toast, null)
})

test("a read again of the same revision keeps the edits, with no toast", () => {
  let draft = afterRead(null, ANSWER, '"41"').draft
  draft = editDraft(draft, "max_retries", "4")
  draft = { ...draft, pending: { key: "k1", body: { max_retries: 4 } } }
  const read = afterRead(draft, ANSWER, '"41"')
  assert.deepEqual(read.draft.edits, { max_retries: "4" })
  assert.deepEqual(read.draft.pending, { key: "k1", body: { max_retries: 4 } })
  assert.deepEqual(read.conflicts, [])
  assert.equal(read.toast, null)
})

test("a read again of a newer revision merges the edits and gives the toast of the merge", () => {
  let draft = afterRead(null, ANSWER, '"41"').draft
  draft = editDraft(draft, "max_retries", "4")
  draft = editDraft(draft, "resolution", "recurse")
  const read = afterRead(draft, { ...ANSWER, max_retries: 5 }, '"43"')
  assert.equal(read.draft.base.max_retries, 5)
  assert.equal(read.draft.etag, '"43"')
  assert.deepEqual(read.draft.edits, { max_retries: "4", resolution: "recurse" })
  assert.deepEqual(read.conflicts, ["max_retries"])
  assert.deepEqual(read.toast, {
    message: { key: "settings.merged", values: { revision: 43 } },
    description: { key: "settings.pickCount", values: { count: 1 } },
  })
})

test("a read again of a newer revision with no conflict gives the toast with one line", () => {
  let draft = afterRead(null, ANSWER, '"41"').draft
  draft = editDraft(draft, "resolution", "recurse")
  const read = afterRead(draft, { ...ANSWER, max_retries: 5 }, '"43"')
  assert.deepEqual(read.conflicts, [])
  assert.deepEqual(read.toast, { message: { key: "settings.merged", values: { revision: 43 } }, description: null })
})

test("a read again whose tag is not a revision gives no toast", () => {
  let draft = afterRead(null, ANSWER, '"41"').draft
  draft = editDraft(draft, "resolution", "recurse")
  const read = afterRead(draft, ANSWER, undefined)
  assert.deepEqual(read.draft.edits, { resolution: "recurse" })
  assert.equal(read.toast, null)
})

test("an edit that the newer revision already made leaves the draft", () => {
  let draft = afterRead(null, ANSWER, '"41"').draft
  draft = editDraft(draft, "max_retries", "5")
  draft = { ...draft, pending: { key: "k1", body: { max_retries: 5 } } }
  const read = afterRead(draft, { ...ANSWER, max_retries: 5 }, '"43"')
  assert.deepEqual(read.draft.edits, {})
  assert.equal(read.draft.pending, null)
  // No change is kept, so no toast says that the changes are kept.
  assert.equal(read.toast, null)
})

test("the count of changes holds each edit, also one that does not parse", () => {
  let draft = newDraft({ max_retries: 2, resolution: "forward" }, '"41"')
  assert.equal(changeCount(draft), 0)
  draft = editDraft(draft, "max_retries", "12a")
  draft = editDraft(draft, "resolution", "recurse")
  assert.equal(changeCount(draft), 2)
})

test("other settings are the keys of the answer that the table of the file does not know", () => {
  const flat = { max_retries: 2, "zones.retry": 900, new_setting: [1, 2], "zones.later": true, listen: ["0.0.0.0:53"] }
  assert.deepEqual(otherSettings(flat, "server"), [
    { key: "new_setting", value: [1, 2] },
    { key: "zones.later", value: true },
    { key: "listen", value: ["0.0.0.0:53"] },
  ])
  assert.deepEqual(otherSettings({ max_retries: 2 }, "server"), [])
})

test("the toast after a save names the revision and links to its row in History", () => {
  assert.deepEqual(savedPhrase(42), { key: "settings.savedAs", values: { revision: 42 } })
  assert.equal(historyHref(42), "/settings/history/?revision=42")
})

test("each entry of still_stored gives the words of its column, with a count or with none", () => {
  const clear = "DELETE /api/querylog"
  assert.deepEqual(stillStoredPhrase({ column: "name", rows: 4120, clear_with: clear }), {
    key: "settings.stillStored.name",
    values: { count: 4120 },
  })
  assert.deepEqual(stillStoredPhrase({ column: "client", rows: 1, clear_with: clear }), {
    key: "settings.stillStored.client",
    values: { count: 1 },
  })
  assert.deepEqual(stillStoredPhrase({ column: "name", clear_with: clear }), {
    key: "settings.stillStored.nameSome",
    values: {},
  })
  assert.deepEqual(stillStoredPhrase({ column: "client", rows: null, clear_with: clear }), {
    key: "settings.stillStored.clientSome",
    values: {},
  })
  assert.deepEqual(stillStoredPhrase({ column: "asn", rows: 9, clear_with: clear }), {
    key: "settings.stillStored.other",
    values: { column: "asn" },
  })
})

test("a draft can save only with a revision, at least one change and no field error", () => {
  const draft = afterRead(null, ANSWER, '"41"').draft
  const changed = editDraft(draft, "max_retries", "4")
  assert.equal(canSave(changed, changesOf(changed)), true)
  assert.equal(canSave(draft, changesOf(draft)), false)
  const broken = editDraft(changed, "zones.retry", "12a")
  assert.equal(canSave(broken, changesOf(broken)), false)
  const untagged = { ...changed, etag: undefined }
  assert.equal(canSave(untagged, changesOf(untagged)), false)
})

test("the review list shows no value, an empty list and an empty text as not set", () => {
  assert.deepEqual(reviewShape(null), { kind: "notSet" })
  assert.deepEqual(reviewShape(undefined), { kind: "notSet" })
  assert.deepEqual(reviewShape([]), { kind: "notSet" })
  assert.deepEqual(reviewShape(""), { kind: "notSet" })
  assert.deepEqual(reviewShape(true), { kind: "switch", on: true })
  assert.deepEqual(reviewShape(false), { kind: "switch", on: false })
  assert.deepEqual(reviewShape(["1.1.1.1", 53]), { kind: "list", entries: ["1.1.1.1", "53"] })
  assert.deepEqual(reviewShape("127.0.0.1:9100"), { kind: "text", text: "127.0.0.1:9100" })
  assert.deepEqual(reviewShape(0), { kind: "text", text: "0" })
})
