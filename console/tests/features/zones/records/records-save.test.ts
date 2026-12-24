import assert from "node:assert/strict"
import { test } from "node:test"

import { NETWORK_PROBLEM_TYPE, type Problem } from "../../../../lib/api/problem.ts"
import type { RecordsChanged } from "../../../../lib/api/zones.ts"
import { sendKeyed, type SentOutcome } from "../../../../lib/drafts/save.ts"
import { withEdit, withReplace } from "../../../../features/zones/records/records-draft.ts"
import {
  afterSave,
  discard,
  withDraft,
  withRead,
  withRowEdit,
  initialRecords,
  type RecordsState,
  startSave,
  unknownShown,
  withReview,
  withShownRead,
} from "../../../../features/zones/records/records-save.ts"

const TAG = '"0c32f53fd4aed9a5850da91b1694746d"'
const OLD = "old.home.arpa. 300 IN A 192.168.1.9"
const NAS = "nas.home.arpa. 300 IN A 192.168.1.20"
const fill = (bytes: Uint8Array<ArrayBuffer>) => bytes.fill(7)
const NO_LINES = { add: [], remove: ["applied" as const], turn_off: [], turn_on: [], set_ttl: [] }

function problem(status: number, rule: string, parts: Partial<Problem> = {}): Problem {
  return { type: `/problems/${rule}`, title: rule, status, detail: rule, ...parts }
}

// A state with one removal in the draft, the review open, and a started save.
function started(state: RecordsState = initialRecords()) {
  const open = withReview({ ...state, draft: withEdit(state.draft, { kind: "remove", line: OLD }) }, true)
  const start = startSave(open, TAG, fill)
  assert.ok(start)
  return start
}

function after(outcome: SentOutcome<RecordsChanged>, from = started()) {
  return afterSave(from.state, from.save, outcome, "home.arpa")
}

test("startSave puts the key on the draft and clears the lines of the last answer", () => {
  const start = started({ ...initialRecords(), moved: true, unknown: true })
  assert.equal(start.save.key, "07".repeat(16))
  assert.deepEqual(start.state.draft.pending, { key: start.save.key, body: { remove: [OLD] } })
  assert.equal(start.state.moved, false)
  assert.equal(start.state.unknown, false)
  assert.equal(startSave(initialRecords(), TAG), null)
})

test("a saved change empties the draft, closes the review, shows the toast and reads again", () => {
  const answer = { command: "records:a:b", result: "applied" as const, serial: 7, outcomes: NO_LINES }
  const { state, effect } = after({ kind: "saved", answer })
  assert.deepEqual(state, initialRecords())
  assert.deepEqual(effect, {
    toast: {
      kind: "saved",
      phrase: { key: "zones.edit.saved", values: { name: "home.arpa", serial: 7 } },
      description: null,
    },
    notice: null,
    reload: true,
    leave: false,
  })
})

test("a refusal keeps the review open with the change that it names, and takes a new key", () => {
  const refusal = problem(422, "absent", { list: "remove", index: 0 })
  const { state, effect } = after({ kind: "refused", problem: refusal, replay: false })
  assert.equal(state.open, true)
  assert.deepEqual(state.shown, { problem: refusal, edit: `row ${OLD}` })
  assert.equal(state.draft.pending, null)
  assert.equal(state.draft.edits.length, 1)
  assert.equal(effect.reload, false)
})

test("a moved version closes the review, keeps the draft with a new key, and reads again", () => {
  const { state, effect } = after({ kind: "failed", problem: problem(409, "version-moved") })
  assert.equal(state.open, false)
  assert.equal(state.moved, true)
  assert.equal(state.draft.edits.length, 1)
  assert.equal(state.draft.pending, null)
  assert.equal(effect.reload, true)
})

test("no answer keeps the review, the key and the line, until the body changes", () => {
  const network = { type: "console/network", title: "Network failure", status: 0 }
  const from = started()
  const { state } = after({ kind: "unknown", problem: network }, from)
  assert.equal(state.open, true)
  assert.equal(state.unknown, true)
  assert.equal(state.draft.pending?.key, from.save.key)
  const closed = withReview(state, false)
  assert.equal(unknownShown(closed), true)
  const edited = { ...closed, draft: withEdit(closed.draft, { kind: "turnOff", line: NAS }) }
  assert.equal(unknownShown(edited), false)
  assert.equal(startSave(closed, TAG)?.save.key, from.save.key)
})

test("a 503 shows the toast and keeps the key, and a 503 recovery-owed takes a new key", () => {
  const busy = after({ kind: "failed", problem: problem(503, "unsettled") })
  assert.equal(busy.state.open, false)
  assert.equal(busy.state.draft.pending?.body.remove?.[0], OLD)
  assert.deepEqual(busy.effect.notice, { kind: "failed", problem: problem(503, "unsettled") })
  assert.equal(busy.effect.reload, false)
  const owed = after({ kind: "failed", problem: problem(503, "recovery-owed") })
  assert.equal(owed.state.draft.pending, null)
})

test("a lost reply, then the stored 500 of a change that did not land, drops the key and reads the records again", async () => {
  const from = started()
  const answers = [problem(0, "network", { type: NETWORK_PROBLEM_TYPE }), problem(500, "not-in-journal")]
  const outcome = await sendKeyed<RecordsChanged>(
    () => Promise.resolve({ ok: false, problem: answers.shift()! }),
    TAG,
    from.save.key,
    { wait: () => Promise.resolve() },
  )
  const { state, effect } = after(outcome, from)
  assert.equal(answers.length, 0)
  assert.equal(state.draft.pending, null)
  assert.equal(state.unknown, false)
  assert.equal(effect.reload, true)
})

test("an abort changes nothing but keeps the key", () => {
  const from = started()
  const { state, effect } = after({ kind: "aborted" }, from)
  assert.deepEqual(state, from.state)
  assert.deepEqual(effect, { toast: null, notice: null, reload: false, leave: false })
})

test("a zone that is gone leaves for the list", () => {
  const { effect } = after({ kind: "failed", problem: problem(404, "not-held") })
  assert.equal(effect.leave, true)
})

test("discard drops the draft and the lines, and reads again where a key waits", () => {
  const waiting = started().state
  assert.deepEqual(discard({ ...waiting, moved: true }), { state: initialRecords(), reload: true })
  const read = { lines: [], complete: true }
  assert.equal(discard({ ...waiting, read }).state.read, read)
  assert.equal(
    discard({ ...initialRecords(), draft: withEdit(initialRecords().draft, { kind: "remove", line: OLD }) }).reload,
    false,
  )
})

test("withRead keeps the read, drops what it makes stale, names it, and a save clears the line", () => {
  const edit = { kind: "edit" as const, old: NAS, line: "nas.home.arpa. IN A 192.168.1.21" }
  const state = { ...initialRecords(), draft: withEdit(initialRecords().draft, edit) }
  const off = { lines: [{ record: NAS, off: true }], complete: true }
  const read = withRead(state, off)
  assert.deepEqual(read.dropped, [{ kind: "edit", line: NAS }])
  assert.deepEqual(read.draft.edits, [])
  assert.equal(read.read, off)
  const on = { lines: [{ record: NAS, off: false }], complete: true }
  assert.equal(withRead(state, on).draft, state.draft)
  const next = withRead({ ...read, draft: withEdit(read.draft, { kind: "remove", line: OLD }) }, off)
  assert.deepEqual(startSave(next, TAG)?.state.dropped, [])
})

// The page puts the read that it shows into the state in the same render.
test("withShownRead takes a new read once, as withRead does, and keeps the state for the same read or none", () => {
  const edit = { kind: "edit" as const, old: NAS, line: "nas.home.arpa. IN A 192.168.1.21" }
  const state = { ...initialRecords(), draft: withEdit(initialRecords().draft, edit) }
  assert.equal(withShownRead(state, null), state)
  const off = { lines: [{ record: NAS, off: true }], complete: true }
  const shown = withShownRead(state, off)
  assert.deepEqual(shown, withRead(state, off))
  assert.deepEqual(shown.dropped, [{ kind: "edit", line: NAS }])
  assert.equal(withShownRead(shown, off), shown)
  // A new read with the same lines is a new read: the page makes a new object only for one.
  assert.notEqual(withShownRead(shown, { ...off }), shown)
})

test("withRowEdit uses the off state of the latest read", () => {
  const state = withRead(initialRecords(), { lines: [{ record: NAS, off: true }], complete: true })
  assert.deepEqual(withRowEdit(state, { record: NAS, off: false }, "192.168.1.21", "300", null).draft, state.draft)
  const on = withRowEdit(initialRecords(), { record: NAS, off: false }, "192.168.1.21", "300", null)
  assert.equal(on.draft.edits.length, 1)
})

test("a replace through withDraft drops the change of the notes of a row that leaves, and keeps the line", () => {
  const WWW = "www.home.arpa. 300 IN A 192.168.1.10"
  const read = withRead(initialRecords(), { lines: [{ record: WWW, off: false, comment: "old" }], complete: true })
  const noted = withRowEdit(read, { record: WWW, off: false, comment: "old" }, "192.168.1.10", "", {
    comment: "new",
    expiry: { kind: "keep" },
  })
  assert.equal(noted.draft.edits[0]?.kind, "notes")
  const replaced = withDraft(noted, (draft) =>
    withReplace(withEdit(draft, { kind: "add", line: "www.home.arpa. IN A 192.168.1.30" }), "www.home.arpa.", "A"),
  )
  assert.deepEqual(
    replaced.draft.edits.map((edit) => edit.kind),
    ["add"],
  )
  assert.deepEqual(replaced.dropped, [{ kind: "note", line: WWW, why: "replaced" }])
  const again = withDraft(replaced, (draft) => draft)
  assert.deepEqual(again.dropped, replaced.dropped)
})

test("withRowEdit of a row that the read shows off keeps the draft, also with a comment in the fields", () => {
  const state = withRead(initialRecords(), { lines: [{ record: NAS, off: true }], complete: true })
  const after = withRowEdit(state, { record: NAS, off: false }, "192.168.1.21", "300", {
    comment: "new",
    expiry: { kind: "keep" },
  })
  assert.deepEqual(after.draft, state.draft)
})
