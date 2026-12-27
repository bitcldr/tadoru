import assert from "node:assert/strict"
import { test } from "node:test"

import { bodyOf, changesOf, editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import {
  afterRead,
  canSave,
  changeCount,
  revisionHref,
  otherSettings,
  savedPhrase,
  stillStoredPhrase,
} from "../../../lib/drafts/form.ts"
import { flatten } from "../../../lib/drafts/values.ts"
import { laterWord, serverTag } from "../../helpers.ts"

const ANSWER = {
  resolution: "forward",
  forwarders: ["1.1.1.1"],
  max_retries: 2,
  root_hints: null,
  zones: { retry: 900, serial: "increment" },
}

test("the first read gives a draft of the flat answer with no edits", () => {
  const read = afterRead(null, ANSWER, serverTag(41))
  assert.deepEqual(read.draft, {
    base: {
      resolution: "forward",
      forwarders: ["1.1.1.1"],
      max_retries: 2,
      root_hints: null,
      "zones.retry": 900,
      "zones.serial": "increment",
    },
    etag: serverTag(41),
    revision: 41,
    edits: {},
    pending: null,
  })
  assert.deepEqual(read.conflicts, [])
  assert.deepEqual(read.notices, [])
})

test("a read again with no edits only replaces the base, with no toast", () => {
  const first = afterRead(null, ANSWER, serverTag(41)).draft
  const read = afterRead(first, { ...ANSWER, max_retries: 5 }, serverTag(43))
  assert.equal(read.draft.base.max_retries, 5)
  assert.equal(read.draft.etag, serverTag(43))
  assert.deepEqual(read.draft.edits, {})
  assert.deepEqual(read.notices, [])
})

test("a read again of the same revision keeps the edits, with no toast", () => {
  let draft = afterRead(null, ANSWER, serverTag(41)).draft
  draft = editDraft(draft, "max_retries", "4")
  draft = { ...draft, pending: { key: "k1", body: { max_retries: 4 } } }
  const read = afterRead(draft, ANSWER, serverTag(41))
  assert.deepEqual(read.draft.edits, { max_retries: "4" })
  assert.deepEqual(read.draft.pending, { key: "k1", body: { max_retries: 4 } })
  assert.deepEqual(read.conflicts, [])
  assert.deepEqual(read.notices, [])
})

test("a read again of a newer revision merges the edits and gives the toast of the merge", () => {
  let draft = afterRead(null, ANSWER, serverTag(41)).draft
  draft = editDraft(draft, "max_retries", "4")
  draft = editDraft(draft, "resolution", "recurse")
  const read = afterRead(draft, { ...ANSWER, max_retries: 5 }, serverTag(43))
  assert.equal(read.draft.base.max_retries, 5)
  assert.equal(read.draft.etag, serverTag(43))
  assert.deepEqual(read.draft.edits, { max_retries: "4", resolution: "recurse" })
  assert.deepEqual(read.conflicts, ["max_retries"])
  assert.deepEqual(read.notices, [
    {
      kind: "info",
      phrase: { key: "settings.merged", values: { revision: 43 } },
      description: { key: "settings.pickCount", values: { count: 1 } },
    },
  ])
})

test("a read again of a newer revision with no conflict gives the toast with one line", () => {
  let draft = afterRead(null, ANSWER, serverTag(41)).draft
  draft = editDraft(draft, "resolution", "recurse")
  const read = afterRead(draft, { ...ANSWER, max_retries: 5 }, serverTag(43))
  assert.deepEqual(read.conflicts, [])
  assert.deepEqual(read.notices, [{ kind: "info", phrase: { key: "settings.merged", values: { revision: 43 } } }])
})

test("a read again whose tag is not a revision gives no toast", () => {
  let draft = afterRead(null, ANSWER, serverTag(41)).draft
  draft = editDraft(draft, "resolution", "recurse")
  const read = afterRead(draft, ANSWER, undefined)
  assert.deepEqual(read.draft.edits, { resolution: "recurse" })
  assert.deepEqual(read.notices, [])
})

test("an edit that the newer revision already made leaves the draft", () => {
  let draft = afterRead(null, ANSWER, serverTag(41)).draft
  draft = editDraft(draft, "max_retries", "5")
  draft = { ...draft, pending: { key: "k1", body: { max_retries: 5 } } }
  const read = afterRead(draft, { ...ANSWER, max_retries: 5 }, serverTag(43))
  assert.deepEqual(read.draft.edits, {})
  assert.equal(read.draft.pending, null)
  // No change is kept, so no toast says that the changes are kept.
  assert.deepEqual(read.notices, [])
})

test("the count of changes holds each edit, also one that does not parse", () => {
  let draft = newDraft({ max_retries: 2, resolution: "forward" }, serverTag(41))
  assert.equal(changeCount(draft), 0)
  draft = editDraft(draft, "max_retries", "12a")
  draft = editDraft(draft, "resolution", "recurse")
  assert.equal(changeCount(draft), 2)
})

// An empty row or a space changes the layout of an access list alone, so it
// counts no change. A typed ! does not parse, and a leave would lose it, so
// it counts.
test("the count of changes leaves out an access edit of the layout alone, and counts a typed !", () => {
  const draft = newDraft({ allow_recursion: ["10.0.0.0/8"] }, serverTag(41))
  const rows = (entry: string) => `[{"deny":false,"entry":"10.0.0.0/8"},{"deny":true,"entry":"${entry}"}]`
  const empty = editDraft(draft, "allow_recursion", rows(""))
  assert.equal(Object.keys(empty.edits).length, 1)
  assert.equal(changeCount(empty), 0)
  assert.equal(changeCount(editDraft(draft, "allow_recursion", rows("!10.1.0.0/16"))), 1)
  assert.equal(changeCount(editDraft(draft, "allow_recursion", rows("10.1.0.0/16"))), 1)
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

test("the rules of who can transfer a zone are no other setting", () => {
  const flat = flatten({ zones: { retry: 900, transfer: { allow: [{ from: ["192.0.2.53"] }] } } })
  assert.deepEqual(otherSettings(flat, "server"), [])
})

test("the toast after a save names the revision and links to its row in the revisions of the audit", () => {
  assert.deepEqual(savedPhrase(42), { key: "settings.savedAs", values: { revision: 42 } })
  assert.deepEqual(revisionHref(42), { to: "/settings/audit/", search: { tab: "revisions", revision: "42" } })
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
  assert.deepEqual(stillStoredPhrase({ column: laterWord("asn"), rows: 9, clear_with: clear }), {
    key: "settings.stillStored.other",
    values: { column: "asn" },
  })
})

test("a draft can save only with a revision, at least one change and no field error", () => {
  const draft = afterRead(null, ANSWER, serverTag(41)).draft
  const changed = editDraft(draft, "max_retries", "4")
  assert.equal(canSave(changed, changesOf(changed)), true)
  assert.equal(canSave(draft, changesOf(draft)), false)
  const broken = editDraft(changed, "zones.retry", "12a")
  assert.equal(canSave(broken, changesOf(broken)), false)
  const untagged = { ...changed, etag: undefined }
  assert.equal(canSave(untagged, changesOf(untagged)), false)
  // An empty ETag is no tag.
  const empty = editDraft(newDraft(draft.base, ""), "max_retries", "4")
  assert.equal(empty.etag, undefined)
  assert.equal(canSave(empty, changesOf(empty)), false)
})

test("a read again of the same revision number with another record gives the toast of the merge", () => {
  // A restore can bring revision 41 back with a new record.
  let draft = afterRead(null, ANSWER, `"41.${"a".repeat(32)}"`).draft
  draft = editDraft(draft, "max_retries", "4")
  const same = afterRead(draft, { ...ANSWER, max_retries: 5 }, `"41.${"a".repeat(32)}"`)
  assert.deepEqual(same.notices, [])
  const restored = afterRead(draft, { ...ANSWER, max_retries: 5 }, `"41.${"b".repeat(32)}"`)
  assert.equal(restored.notices.length, 1)
  assert.deepEqual(restored.conflicts, ["max_retries"])
})

test("otherSettings of blocking.toml leaves out the four lists, which other pages change", () => {
  const flat = { mode: "zero", source: [], block: [], allow: [], regex: [], later: 1 }
  assert.deepEqual(otherSettings(flat, "blocking"), [{ key: "later", value: 1 }])
})

test("a newer report of the defaults of the gates is no edit, no conflict and no change", () => {
  const read = (rules: number) => ({ min_rules: null, gate_defaults: { url: { min_rules: rules } } })
  const { draft } = afterRead(null, read(100), serverTag(41))
  assert.equal(editDraft(draft, "gate_defaults", "1"), draft)
  const edited = editDraft(draft, "min_rules", "40")
  const next = afterRead(edited, read(200), serverTag(42))
  assert.deepEqual(next.conflicts, [])
  assert.deepEqual(next.draft.edits, { min_rules: "40" })
  assert.deepEqual(bodyOf(changesOf(next.draft).changes), { min_rules: 40 })
})
