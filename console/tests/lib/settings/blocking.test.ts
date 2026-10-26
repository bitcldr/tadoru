import assert from "node:assert/strict"
import { test } from "node:test"

import { editInDraft, fieldsInDraft, hiddenKeys, settleDraft, settleRead } from "../../../lib/settings/blocking.ts"
import { conflictsAfterRead, pickValue } from "../../../lib/settings/conflicts.ts"
import { newDraft } from "../../../lib/settings/draft.ts"
import { fieldsOf } from "../../../lib/settings/fields.ts"
import { afterRead } from "../../../lib/settings/form.ts"
import { rulesOf, withRules } from "../../../lib/settings/rules.ts"
import { readFixture } from "../../helpers.ts"

const rules = rulesOf(readFixture(), "blocking")
const FIELDS = fieldsOf("blocking").map((field) => withRules(field, rules))
const TAG = '"7.0123456789abcdef0123456789abcdef"'
const TAG2 = '"8.0123456789abcdef0123456789abcdef"'

function read(base: Record<string, unknown>) {
  return newDraft({ mode: "zero", block_v4: null, block_v6: null, refresh_hours: 24, ...base }, TAG)
}

const keys = (fields: readonly { key: string }[]) => fields.map((field) => field.key)

test("a change of the mode away from address with one address puts null in that address alone", () => {
  const draft = editInDraft("blocking", read({ mode: "address", block_v4: "0.0.0.0" }), "mode", "nxdomain", FIELDS)
  assert.deepEqual(draft.edits, { mode: "nxdomain", block_v4: null })
})

test("a change of the mode away from address with two addresses puts null in both", () => {
  const base = read({ mode: "address", block_v4: "0.0.0.0", block_v6: "::" })
  assert.deepEqual(editInDraft("blocking", base, "mode", "zero", FIELDS).edits, {
    mode: "zero",
    block_v4: null,
    block_v6: null,
  })
})

test("Use the default on the mode address with both addresses puts null in all three", () => {
  const base = read({ mode: "address", block_v4: "0.0.0.0", block_v6: "::" })
  assert.deepEqual(editInDraft("blocking", base, "mode", null, FIELDS).edits, {
    mode: null,
    block_v4: null,
    block_v6: null,
  })
})

test("a change to address touches no address, and an address typed before goes with the mode", () => {
  const typed = editInDraft("blocking", read({}), "mode", "address", FIELDS)
  assert.deepEqual(typed.edits, { mode: "address" })
  const withAddress = editInDraft("blocking", typed, "block_v4", "192.0.2.1", FIELDS)
  assert.deepEqual(editInDraft("blocking", withAddress, "mode", "zero", FIELDS).edits, {})
})

test("another file takes the edit alone", () => {
  const draft = newDraft({ resolution: "recursive" }, TAG)
  assert.deepEqual(editInDraft("server", draft, "resolution", "forward", FIELDS).edits, { resolution: "forward" })
})

test("the addresses show only while the draft holds the mode address", () => {
  assert.deepEqual(
    keys(fieldsInDraft("blocking", FIELDS, read({}))).filter((key) => key.startsWith("block_v")),
    [],
  )
  const address = editInDraft("blocking", read({}), "mode", "address", FIELDS)
  assert.deepEqual(
    keys(fieldsInDraft("blocking", FIELDS, address)).filter((key) => key.startsWith("block_v")),
    ["block_v4", "block_v6"],
  )
  assert.equal(fieldsInDraft("blocking", FIELDS, read({ mode: "address" })).length, 17)
})

test("the upper limit of min_refresh_minutes is refresh_hours of the draft times 60", () => {
  const most = (draft: ReturnType<typeof read>) =>
    fieldsInDraft("blocking", FIELDS, draft).find((field) => field.key === "min_refresh_minutes")?.most
  assert.equal(most(read({})), 1440)
  assert.equal(most(editInDraft("blocking", read({}), "refresh_hours", "2", FIELDS)), 120)
  assert.equal(most(editInDraft("blocking", read({}), "refresh_hours", "two", FIELDS)), 1440)
  assert.equal(most(editInDraft("blocking", read({ refresh_hours: 6 }), "refresh_hours", null, FIELDS)), 1440)
  assert.equal(most(read({ refresh_hours: null })), 1440)
})

test("address, then another mode, then address again gives the read back, with no edit", () => {
  const base = read({ mode: "address", block_v4: "0.0.0.0", block_v6: "::" })
  const away = editInDraft("blocking", base, "mode", "zero", FIELDS)
  assert.deepEqual(editInDraft("blocking", away, "mode", "address", FIELDS).edits, {})
})

test("a merge that leaves an address edit under a mode that is not address leaves no conflict on it", () => {
  // The user typed an address; another writer turned the mode to zero.
  const mine = editInDraft("blocking", read({ mode: "address", block_v4: "0.0.0.0" }), "block_v4", "192.0.2.1", FIELDS)
  const next = afterRead(mine, { mode: "zero", block_v4: null, block_v6: null, refresh_hours: 24 }, TAG2)
  assert.deepEqual(next.conflicts, ["block_v4"])
  const settled = settleDraft("blocking", next.draft, FIELDS)
  assert.deepEqual(conflictsAfterRead([], next.conflicts, settled), [])
})

test("a field in conflict or refused shows, whatever the mode", () => {
  const shown = keys(fieldsInDraft("blocking", FIELDS, read({}), ["block_v6"]))
  assert.ok(shown.includes("block_v6"))
  assert.ok(!shown.includes("block_v4"))
})

test("a pick of mine on the mode after another writer set address puts null in the addresses that theirs holds", () => {
  const mine = editInDraft("blocking", read({}), "mode", "nxdomain", FIELDS)
  const next = afterRead(mine, { mode: "address", block_v4: "198.51.100.7", block_v6: null, refresh_hours: 24 }, TAG2)
  assert.deepEqual(next.conflicts, ["mode"])
  const conflicts = conflictsAfterRead([], next.conflicts, next.draft)
  const settled = settleDraft("blocking", next.draft, FIELDS)
  const mineDraft = pickValue(settled, conflicts, "mode", "mine").draft
  assert.deepEqual(settleDraft("blocking", mineDraft, FIELDS, "mode").edits, { mode: "nxdomain", block_v4: null })
  const theirs = pickValue(settled, conflicts, "mode", "theirs").draft
  assert.deepEqual(settleDraft("blocking", theirs, FIELDS, "mode").edits, {})
})

test("the limit of min_refresh_minutes takes refresh_hours only within its limits", () => {
  const most = (draft: ReturnType<typeof read>) =>
    fieldsInDraft("blocking", FIELDS, draft).find((field) => field.key === "min_refresh_minutes")?.most
  assert.equal(most(editInDraft("blocking", read({}), "refresh_hours", "0", FIELDS)), 1440)
  assert.equal(most(editInDraft("blocking", read({}), "refresh_hours", "-3", FIELDS)), 1440)
  assert.equal(most(editInDraft("blocking", read({}), "refresh_hours", "9000", FIELDS)), 1440)
})

test("the keys that a rule hides, for the refusal of a field that went", () => {
  assert.deepEqual(hiddenKeys("blocking", FIELDS, read({})), ["block_v4", "block_v6"])
  assert.deepEqual(hiddenKeys("blocking", FIELDS, read({ mode: "address" })), [])
  assert.deepEqual(hiddenKeys("server", FIELDS, read({})), [])
})

test("a conflict that the rule settled away gives no merge notice and nothing to focus", () => {
  const mine = editInDraft("blocking", read({ mode: "address", block_v4: "0.0.0.0" }), "block_v4", "192.0.2.1", FIELDS)
  const next = afterRead(mine, { mode: "zero", block_v4: null, block_v6: null, refresh_hours: 24 }, TAG2)
  assert.equal(next.notices.length, 1)
  const settled = settleRead("blocking", next, FIELDS)
  assert.deepEqual(settled.conflicts, [])
  assert.deepEqual(settled.notices, [])
  assert.deepEqual(settled.draft.edits, {})
})

test("Use the default on block_v6, then zero, then address, keeps the null of the user", () => {
  let draft = read({ mode: "address", block_v4: "0.0.0.0", block_v6: "::" })
  draft = editInDraft("blocking", draft, "block_v6", null, FIELDS)
  draft = editInDraft("blocking", draft, "mode", "zero", FIELDS)
  assert.deepEqual(draft.edits, { block_v6: null, mode: "zero", block_v4: null })
  draft = editInDraft("blocking", draft, "mode", "address", FIELDS)
  assert.deepEqual(draft.edits, { block_v6: null })
})
