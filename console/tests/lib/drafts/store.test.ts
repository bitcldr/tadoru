// The section "Query log store" of This node in its two states, a node whose
// query log lives on the disk and a node whose query log lives in memory. Both
// settings carry x-restart in the schema, so a change of either says "Applies
// after a restart" until the check answers.
// The check of the server then names in waits_for_restart only the changes
// that wait: telemetry_storage where the place differs from the place of the
// start, and telemetry_memory_mib only where the start and the revision both
// ask for memory. The form follows that list.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { CheckedChange } from "../../../lib/api/settings.ts"
import { checkOutcome, restartLine, waitsForRestart } from "../../../lib/drafts/check.ts"
import { bodyOf, changesOf, type Draft, editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import { fieldsOf } from "../../../lib/drafts/fields.ts"
import { rulesOf, withRules } from "../../../lib/drafts/rules.ts"
import { inputOf } from "../../../lib/drafts/values.ts"
import { readFixture, serverTag } from "../../helpers.ts"

const RULES = rulesOf(readFixture(), "node")
const STORE = fieldsOf("node")
  .filter((field) => field.section === "store")
  .map((field) => withRules(field, RULES))

const DISK = { telemetry_storage: "disk", telemetry_memory_mib: 64 }
const MEMORY = { telemetry_storage: "memory", telemetry_memory_mib: 64 }

function draftOf(base: Record<string, unknown>, edits: Record<string, string>): Draft {
  let draft = newDraft(base, serverTag(7))
  for (const [key, input] of Object.entries(edits)) draft = editDraft(draft, key, input)
  return draft
}

function accepted(waits: string[]) {
  const data: CheckedChange = {
    revision: 7,
    unchanged: false,
    waits_for_restart: waits,
    results_owed: false,
    warnings: [],
  }
  return checkOutcome("node", { ok: true, data, etag: undefined })
}

test("the section shows the place and the room of the read, on the disk and in memory", () => {
  assert.deepEqual(
    STORE.map((field) => field.key),
    ["telemetry_storage", "telemetry_memory_mib"],
  )
  const [place, room] = STORE
  assert.ok(place && room)
  assert.equal(inputOf(place, DISK.telemetry_storage), "disk")
  assert.equal(inputOf(place, MEMORY.telemetry_storage), "memory")
  assert.equal(inputOf(room, 64), "64")
})

test("on the disk, a move to memory waits for a restart, and the check keeps the mark", () => {
  const { changes, errors } = changesOf(draftOf(DISK, { telemetry_storage: "memory" }), RULES)
  assert.deepEqual(errors, {})
  assert.deepEqual(changes, [{ key: "telemetry_storage", old: "disk", new: "memory", restart: true }])
  assert.deepEqual(bodyOf(changes), { telemetry_storage: "memory" })
  assert.deepEqual(restartLine("node", null, changes), { key: "settings.restartLine", values: { count: 1 } })
  const check = accepted(["telemetry_storage"])
  assert.equal(waitsForRestart("node", check, changes[0]!), true)
  assert.deepEqual(restartLine("node", check, changes), { key: "settings.check.waits", values: { count: 1 } })
})

test("on the disk, a new room has the mark of the schema, and loses it where the check names nothing", () => {
  const { changes } = changesOf(draftOf(DISK, { telemetry_memory_mib: "128" }), RULES)
  assert.deepEqual(changes, [{ key: "telemetry_memory_mib", old: 64, new: 128, restart: true }])
  assert.deepEqual(restartLine("node", null, changes), { key: "settings.restartLine", values: { count: 1 } })
  // The start asked for the disk, so the room does nothing until memory runs.
  const check = accepted([])
  assert.equal(waitsForRestart("node", check, changes[0]!), false)
  assert.equal(restartLine("node", check, changes), null)
})

test("in memory, a new room waits for a restart where the check names it", () => {
  const { changes } = changesOf(draftOf(MEMORY, { telemetry_memory_mib: "256" }), RULES)
  assert.deepEqual(changes, [{ key: "telemetry_memory_mib", old: 64, new: 256, restart: true }])
  assert.deepEqual(bodyOf(changes), { telemetry_memory_mib: 256 })
  const check = accepted(["telemetry_memory_mib"])
  assert.equal(waitsForRestart("node", check, changes[0]!), true)
  assert.deepEqual(restartLine("node", check, changes), { key: "settings.check.waits", values: { count: 1 } })
})

test("in memory, a move back to the disk and a new room give two marks", () => {
  const { changes } = changesOf(draftOf(MEMORY, { telemetry_storage: "disk", telemetry_memory_mib: "32" }), RULES)
  assert.deepEqual(
    changes.map((change) => [change.key, change.restart]),
    [
      ["telemetry_storage", true],
      ["telemetry_memory_mib", true],
    ],
  )
  assert.deepEqual(restartLine("node", null, changes), { key: "settings.restartLine", values: { count: 2 } })
  // The revision asks for the disk, so only the place waits.
  const check = accepted(["telemetry_storage"])
  assert.deepEqual(
    changes.map((change) => waitsForRestart("node", check, change)),
    [true, false],
  )
})

// The form keeps no range of its own: the check of the server refuses a room
// out of 16 to 4096 MiB, and a room whose days of counts do not fit.
test("a room with a unit typed after it is an error of the field, and no change", () => {
  const { changes, errors } = changesOf(draftOf(MEMORY, { telemetry_memory_mib: "64 MiB" }), RULES)
  assert.deepEqual(changes, [])
  assert.deepEqual(errors.telemetry_memory_mib, { key: "settings.wholeNumber", values: {} })
})
