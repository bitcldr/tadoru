// The steps of a settings form as one reducer: a read, an edit, a pick, "Discard", the run of the
// check in the review, and the save with its outcome. The rules are the pure functions of
// lib/drafts/ and of blocking.ts. useSettingsForm keeps the state with useReducer, and runs the
// requests and the toasts. A step reads no clock, and no random value reaches its state: the read
// step asks saveRequest whether the draft can save, and drops the new key that it makes. So the
// same step on the same state always gives the same state. The design is in
// docs/04-server/01-forms.md.

import type { Result } from "../../lib/api/client.ts"
import type { CheckedChange, Settings } from "../../lib/api/settings.ts"
import {
  afterCheck,
  afterReadRun,
  type CheckRun,
  type CheckStart,
  closeCheck,
  dropCheck,
  NO_CHECK,
} from "../../lib/drafts/check.ts"
import { type Choice, type Conflict, editConflict, pickValue } from "../../lib/drafts/conflicts.ts"
import type { Draft, Pending } from "../../lib/drafts/draft.ts"
import type { Field, SettingsFile } from "../../lib/drafts/fields.ts"
import { afterSave, type Refusal, type SaveRequest } from "../../lib/drafts/outcome.ts"
import type { RuleBook } from "../../lib/drafts/rules.ts"
import type { SaveOutcome } from "../../lib/drafts/save.ts"
import type { Answer, Input } from "../../lib/drafts/values.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import { editInDraft, hiddenKeys, settleDraft } from "./blocking.ts"
import { takeRead } from "./reads.ts"

export type Form = {
  // The draft of the form, or null before the first read.
  draft: Draft | null
  // The settings that both sides changed to different values, each with the pick of the user.
  conflicts: readonly Conflict[]
  // The conflicts of the last merge. The form opens the tab of the first one.
  merged: readonly string[]
  refusal: Refusal | null
  // The last save gave no outcome, and its key waits on the draft.
  unknown: boolean
  // The run of the dry run of the review (ADR-036).
  run: CheckRun
}

export const NO_FORM: Form = { draft: null, conflicts: [], merged: [], refusal: null, unknown: false, run: NO_CHECK }

// The file, the fields and the rules come with each step that needs them, so the reducer holds no
// value of the page. The check and the save start from the hook, because their key is random.
// Each takes the start that the hook made from the state before it.
export type FormAction =
  | { kind: "read"; file: SettingsFile; read: Settings<Answer>; fields: readonly Field[] }
  | { kind: "edit"; file: SettingsFile; fields: readonly Field[]; key: string; input: Input }
  | { kind: "pick"; file: SettingsFile; fields: readonly Field[]; key: string; choice: Choice }
  | { kind: "discard" }
  | { kind: "check"; start: CheckStart }
  | { kind: "checked"; file: SettingsFile; token: number; result: Result<CheckedChange> }
  | { kind: "close" }
  | { kind: "save"; request: SaveRequest | null }
  | { kind: "settle"; file: SettingsFile; sent: Pending; outcome: SaveOutcome; rules: RuleBook }

// The state after a step, the toasts that it asks for, and `again`: a read landed while the review
// is open, so the check runs again on the new read.
export type FormStep = { form: Form; notices: Notice[]; again: boolean }

export function formStep(form: Form, action: FormAction): FormStep {
  const { draft } = form
  switch (action.kind) {
    // Each new answer lands under the draft. A check answers for the revision of its If-Match, so
    // the run closes, or the check runs again where the review is open.
    case "read": {
      const next = takeRead(action.file, form, action.read, action.fields)
      const read = { ...form, draft: next.draft, conflicts: next.conflicts, merged: next.merged }
      const after = afterReadRun(read.run, read.draft, read.conflicts)
      if (after.kind === "again") return { form: read, notices: next.notices, again: true }
      return { form: { ...read, run: after.run }, notices: next.notices, again: false }
    }
    // An edit of a field in conflict is the value of the user, and counts as a pick of it. The
    // refusal goes with an edit of its field: by the user, by a rule, or a field that a rule now
    // hides. The check answered for the body before the edit.
    case "edit": {
      if (draft === null) return still(form)
      const { file, fields, key, input } = action
      const next = editInDraft(file, draft, key, input, fields)
      const field = form.refusal?.field ?? null
      const gone =
        field !== null &&
        (field === key || next.edits[field] !== draft.edits[field] || hiddenKeys(file, fields, next).includes(field))
      return still({
        ...form,
        draft: next,
        refusal: gone ? null : form.refusal,
        conflicts: editConflict(form.conflicts, key, input),
        run: dropCheck(form.run, form.run.open),
      })
    }
    case "pick": {
      if (draft === null) return still(form)
      const next = pickValue(draft, form.conflicts, action.key, action.choice)
      return still({
        ...form,
        draft: settleDraft(action.file, next.draft, action.fields, action.key),
        conflicts: next.conflicts,
      })
    }
    // The form goes back to the values of the server. The pending save goes with the edits, and so
    // do the refusal and the line of no answer.
    case "discard":
      return still({
        ...form,
        draft: draft ? { ...draft, edits: {}, pending: null, checked: null } : draft,
        conflicts: [],
        merged: [],
        refusal: null,
        unknown: false,
        run: dropCheck(form.run, false),
      })
    // A form that cannot save sends no check, and its draft stays.
    case "check": {
      const { start } = action
      return still({ ...form, run: start.run, draft: start.request === null ? draft : start.draft })
    }
    case "checked":
      return still({ ...form, run: afterCheck(form.run, action.token, action.file, action.result) })
    // The review closed with no save. The refused field of the check becomes the refusal of the
    // form, so its tab opens and the field takes the focus.
    case "close": {
      const next = closeCheck(form.run, null)
      return still({ ...form, run: next.run, refusal: next.refusal ?? form.refusal })
    }
    // A save gives its own answer, so the check goes, and the dialog closes. A form that cannot
    // save only closes the run.
    case "save": {
      const { request } = action
      if (request === null) return still({ ...form, run: dropCheck(form.run, false) })
      return still({ ...form, draft: request.draft, refusal: null, run: dropCheck(form.run, false) })
    }
    // The outcome lands on the form as it is when the answer comes, so an edit made during the save
    // stays. A closed page gives aborted, and changes nothing.
    case "settle": {
      if (action.outcome.kind === "aborted" || draft === null) return still(form)
      const state = { draft, conflicts: form.conflicts, unknown: form.unknown }
      const after = afterSave(action.file, state, action.sent, action.outcome, action.rules)
      return {
        form: {
          ...form,
          draft: after.draft,
          conflicts: after.conflicts,
          merged: after.conflicts.length === 0 ? [] : form.merged,
          unknown: after.unknown,
          refusal: after.refusal,
        },
        notices: after.notices,
        again: false,
      }
    }
  }
}

// The reducer of useReducer: the state of formStep, with no toasts.
export function nextForm(form: Form, action: FormAction): Form {
  return formStep(form, action).form
}

function still(form: Form): FormStep {
  return { form, notices: [], again: false }
}
