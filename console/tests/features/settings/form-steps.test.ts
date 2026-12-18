// formStep of features/settings/form-steps.ts: each step of a settings form, as useSettingsForm
// runs it with useReducer. The rules under each step have their own tests. These tests hold what
// each step changes, and what it leaves alone.
import assert from "node:assert/strict"
import { test } from "node:test"

import { type Form, type FormAction, formStep, nextForm, NO_FORM } from "../../../features/settings/form-steps.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import { checkStart, type CheckRun, NO_CHECK } from "../../../lib/drafts/check.ts"
import type { Conflict } from "../../../lib/drafts/conflicts.ts"
import { newDraft } from "../../../lib/drafts/draft.ts"
import { fieldsOf } from "../../../lib/drafts/fields.ts"
import { mergeNotice } from "../../../lib/drafts/merge.ts"
import { saveRequest } from "../../../lib/drafts/outcome.ts"
import { NO_RULES } from "../../../lib/drafts/rules.ts"
import { serverTag } from "../../helpers.ts"

const FIELDS = fieldsOf("server")
const BLOCKING = fieldsOf("blocking")
const BASE = { max_retries: 2, cache_bytes: 1024 }
const INVALID: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }
const ones = (bytes: Uint8Array): Uint8Array => bytes.fill(1)

const read = (settings: Record<string, unknown>, revision: number): FormAction => ({
  kind: "read",
  file: "server",
  read: { settings, etag: serverTag(revision) },
  fields: FIELDS,
})
const edit = (key: string, input: string): FormAction => ({ kind: "edit", file: "server", fields: FIELDS, key, input })

// The form after its first read of revision 41, with an edit of max_retries.
function edited(input = "4"): Form {
  return nextForm(nextForm(NO_FORM, read(BASE, 41)), edit("max_retries", input))
}

const open = (run: CheckRun): CheckRun => ({ ...run, open: true })
const refusal = (field: string | null) => ({ field, problem: INVALID })

test("the first read gives the draft of its answer, with no notice, and closes the run", () => {
  const step = formStep(NO_FORM, read(BASE, 41))
  assert.deepEqual(step.form.draft, newDraft(BASE, serverTag(41)))
  assert.deepEqual(step.form.conflicts, [])
  assert.deepEqual(step.notices, [])
  assert.equal(step.again, false)
  assert.deepEqual(step.form.run, { token: 1, open: false, check: null })
})

test("a read over an edit of the same setting gives a conflict, its merged key and the notice", () => {
  const step = formStep(edited(), read({ ...BASE, max_retries: 6 }, 42))
  assert.equal(step.form.draft?.etag, serverTag(42))
  assert.deepEqual(step.form.conflicts, [{ key: "max_retries", mine: "4", revision: 42, pick: null }])
  assert.deepEqual(step.form.merged, ["max_retries"])
  assert.deepEqual(step.notices, [mergeNotice(42, 1)])
})

test("a read while the review is open runs the check again, and keeps the run", () => {
  const form = { ...edited(), run: open(NO_CHECK) }
  const step = formStep(form, read({ ...BASE, cache_bytes: 2048 }, 42))
  assert.equal(step.again, true)
  assert.equal(step.form.run, form.run)
  assert.equal(step.form.draft?.etag, serverTag(42))
})

test("a read while the review is open with nothing left to save closes the run", () => {
  const form = { ...edited(), run: { token: 4, open: true, check: { kind: "checking" as const } } }
  const step = formStep(form, read({ ...BASE, max_retries: 4 }, 42))
  assert.equal(step.again, false)
  assert.deepEqual(step.form.run, { token: 5, open: false, check: null })
})

test("an edit before the first read changes nothing", () => {
  assert.equal(nextForm(NO_FORM, edit("max_retries", "4")), NO_FORM)
})

test("an edit goes into the draft, and ends the check but keeps the review open", () => {
  const form = {
    ...nextForm(NO_FORM, read(BASE, 41)),
    run: { token: 2, open: true, check: { kind: "checking" as const } },
  }
  const after = nextForm(form, edit("max_retries", "4"))
  assert.deepEqual(after.draft?.edits, { max_retries: "4" })
  assert.deepEqual(after.run, { token: 3, open: true, check: null })
})

test("an edit of a setting in conflict counts as a pick of the value of the user", () => {
  const conflicts: Conflict[] = [{ key: "max_retries", mine: "4", revision: 42, pick: null }]
  const after = nextForm({ ...edited(), conflicts }, edit("max_retries", "7"))
  assert.deepEqual(after.conflicts, [{ key: "max_retries", mine: "7", revision: 42, pick: "mine" }])
})

test("an edit of the refused field clears the refusal, and an edit of another field keeps it", () => {
  const form = { ...edited(), refusal: refusal("max_retries") }
  assert.equal(nextForm(form, edit("cache_bytes", "2048")).refusal, form.refusal)
  assert.equal(nextForm(form, edit("max_retries", "5")).refusal, null)
  // The same input again leaves the edit as it was, and still clears the refusal of its field.
  assert.equal(nextForm(form, edit("max_retries", "4")).refusal, null)
  const above = { ...edited(), refusal: refusal(null) }
  assert.equal(nextForm(above, edit("max_retries", "5")).refusal, above.refusal)
})

// blocking.toml: a mode away from `address` hides the two addresses.
test("an edit that a rule turns into a change of the refused field, or that hides it, clears the refusal", () => {
  const blocking = (base: Record<string, unknown>): Form => ({
    ...NO_FORM,
    draft: newDraft({ mode: "address", block_v6: null, refresh_hours: 24, ...base }, serverTag(41)),
    refusal: refusal("block_v4"),
  })
  const mode: FormAction = { kind: "edit", file: "blocking", fields: BLOCKING, key: "mode", input: "zero" }
  const ruled = nextForm(blocking({ block_v4: "0.0.0.0" }), mode)
  assert.deepEqual(ruled.draft?.edits, { mode: "zero", block_v4: null })
  assert.equal(ruled.refusal, null)
  const hidden = nextForm(blocking({ block_v4: null }), mode)
  assert.deepEqual(hidden.draft?.edits, { mode: "zero" })
  assert.equal(hidden.refusal, null)
  const kept = nextForm(blocking({ block_v4: null }), { ...mode, key: "refresh_hours", input: "12" })
  assert.notEqual(kept.refusal, null)
  // The mode back to address puts the address of the read back, and shows the field again.
  const back = nextForm({ ...ruled, refusal: refusal("block_v4") }, { ...mode, input: "address" })
  assert.equal(back.draft?.edits.block_v4, undefined)
  assert.equal(back.refusal, null)
})

test("a pick of mine puts the edit back, a pick of theirs drops it, and neither touches the run", () => {
  const form = nextForm(edited(), read({ ...BASE, max_retries: 6 }, 42))
  const theirs = nextForm(form, { kind: "pick", file: "server", fields: FIELDS, key: "max_retries", choice: "theirs" })
  assert.deepEqual(theirs.draft?.edits, {})
  assert.equal(theirs.conflicts[0]?.pick, "theirs")
  assert.equal(theirs.run, form.run)
  const mine = nextForm(theirs, { kind: "pick", file: "server", fields: FIELDS, key: "max_retries", choice: "mine" })
  assert.deepEqual(mine.draft?.edits, { max_retries: "4" })
  assert.equal(mine.conflicts[0]?.pick, "mine")
  const none = { kind: "pick", file: "server", fields: FIELDS, key: "max_retries", choice: "mine" } as const
  assert.equal(nextForm(NO_FORM, none), NO_FORM)
})

test("Discard drops the edits, the pending save, the conflicts, the refusal and the line of no answer", () => {
  const request = saveRequest(edited().draft, [], ones)
  assert.ok(request)
  const form: Form = {
    draft: { ...request.draft, checked: request.pending },
    conflicts: [{ key: "max_retries", mine: "4", revision: 42, pick: "mine" }],
    merged: ["max_retries"],
    refusal: refusal("max_retries"),
    unknown: true,
    run: { token: 3, open: true, check: { kind: "checking" } },
  }
  const after = nextForm(form, { kind: "discard" })
  assert.deepEqual(after.draft, { ...request.draft, edits: {}, pending: null, checked: null })
  assert.deepEqual(after.conflicts, [])
  assert.deepEqual(after.merged, [])
  assert.equal(after.refusal, null)
  assert.equal(after.unknown, false)
  assert.deepEqual(after.run, { token: 4, open: false, check: null })
})

test("the check as the review opens takes the run and the key of its start, and the answer of its token shows", () => {
  const form = edited()
  const start = checkStart(form.run, form.draft, form.conflicts, ones)
  assert.ok(start.request)
  const checking = nextForm(form, { kind: "check", start })
  assert.equal(checking.run, start.run)
  assert.equal(checking.draft, start.draft)
  const result = {
    ok: true as const,
    data: { revision: 42, unchanged: false, waits_for_restart: [], results_owed: false, warnings: [] },
    etag: undefined,
  }
  const answered = nextForm(checking, { kind: "checked", file: "server", token: start.run.token, result })
  assert.equal(answered.run.check?.kind, "accepted")
  const late = nextForm(checking, { kind: "checked", file: "server", token: start.run.token - 1, result })
  assert.equal(late.run.check?.kind, "checking")
})

test("a check of a form that cannot save opens the run with no check, and keeps the draft", () => {
  const form = nextForm(NO_FORM, read(BASE, 41))
  const start = checkStart(form.run, form.draft, form.conflicts, ones)
  const after = nextForm(form, { kind: "check", start: { ...start, draft: null } })
  assert.equal(start.request, null)
  assert.deepEqual(after.run, { token: form.run.token + 1, open: true, check: null })
  assert.equal(after.draft, form.draft)
})

test("a close turns the refused field of the check into the refusal, and else keeps the refusal", () => {
  const check = { kind: "refused" as const, field: "max_retries", problem: INVALID, provisional: false }
  const refused = nextForm({ ...edited(), run: { token: 3, open: true, check } }, { kind: "close" })
  assert.deepEqual(refused.refusal, refusal("max_retries"))
  assert.deepEqual(refused.run, { token: 4, open: false, check: null })
  const form = { ...edited(), refusal: refusal(null), run: open(NO_CHECK) }
  assert.equal(nextForm(form, { kind: "close" }).refusal, form.refusal)
})

test("a save puts its key on the draft, clears the refusal and closes the run", () => {
  const form = { ...edited(), refusal: refusal(null), run: open(NO_CHECK) }
  const request = saveRequest(form.draft, form.conflicts, ones)
  assert.ok(request)
  const after = nextForm(form, { kind: "save", request })
  assert.equal(after.draft, request.draft)
  assert.equal(after.refusal, null)
  assert.deepEqual(after.run, { token: 1, open: false, check: null })
  const none = nextForm(form, { kind: "save", request: null })
  assert.equal(none.draft, form.draft)
  assert.equal(none.refusal, form.refusal)
  assert.deepEqual(none.run, { token: 1, open: false, check: null })
})

test("the outcome of a save lands on the form, with its toasts", () => {
  const form = edited()
  const request = saveRequest(form.draft, form.conflicts, ones)
  assert.ok(request)
  const sending = { ...nextForm(form, { kind: "save", request }), merged: ["max_retries"] }
  const settle = (outcome: Extract<FormAction, { kind: "settle" }>["outcome"]): FormAction => ({
    kind: "settle",
    file: "server",
    sent: request.pending,
    outcome,
    rules: NO_RULES,
  })
  const saved = formStep(sending, settle({ kind: "saved", revision: 42, stillStored: [], waits: [] }))
  assert.deepEqual(saved.form.draft?.edits, {})
  assert.deepEqual(saved.form.merged, [])
  assert.equal(saved.notices[0]?.kind, "saved")
  const refused = formStep(
    sending,
    settle({ kind: "refused", problem: { ...INVALID, setting: "max_retries" }, replay: false }),
  )
  assert.deepEqual(refused.form.refusal, { field: "max_retries", problem: { ...INVALID, setting: "max_retries" } })
  assert.deepEqual(refused.form.draft?.edits, { max_retries: "4" })
  assert.deepEqual(refused.notices, [])
  const unknown = formStep(sending, settle({ kind: "unknown", problem: INVALID }))
  assert.equal(unknown.form.unknown, true)
  assert.equal(unknown.form.draft?.pending, request.pending)
  assert.equal(formStep(sending, settle({ kind: "aborted" })).form, sending)
  // A conflict that stays after the outcome keeps the merged keys, so its tab stays open.
  const picked: Conflict[] = [{ key: "max_retries", mine: "4", revision: 41, pick: "mine" }]
  const kept = formStep({ ...sending, conflicts: picked }, settle({ kind: "unknown", problem: INVALID }))
  assert.deepEqual(kept.form.conflicts, picked)
  assert.deepEqual(kept.form.merged, ["max_retries"])
  assert.equal(formStep(NO_FORM, settle({ kind: "saved", revision: 42, stillStored: [], waits: [] })).form, NO_FORM)
})

// The hook runs each step on its ref and in React. The two agree only where the same steps from the
// same state give the same state.
test("the same steps from the same state give the same state", () => {
  const form = edited()
  const start = checkStart(form.run, form.draft, form.conflicts, ones)
  const steps: FormAction[] = [
    { kind: "check", start },
    read({ ...BASE, max_retries: 6 }, 42),
    { kind: "pick", file: "server", fields: FIELDS, key: "max_retries", choice: "mine" },
    edit("cache_bytes", "2048"),
    { kind: "close" },
  ]
  const run = () => steps.reduce(nextForm, form)
  assert.deepEqual(run(), run())
})
