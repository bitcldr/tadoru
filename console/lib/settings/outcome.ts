// The state of a settings form before and after a save, as pure functions,
// so a test holds the rules that the hook follows. A save keeps its key on
// the draft until the outcome is known or the body changes (ADR-016,
// ADR-023). The History page uses the same key rule and the same toasts for a
// rollback, in lib/revisions/view.ts. The design is in
// docs/04-server/01-forms.md, under "When the server refuses".

import type { Problem } from "../api/problem.ts"
import type { SettingsBody } from "../api/settings.ts"
import type { Notice } from "../feedback/toast.ts"
import { type Conflict, waiting } from "./conflicts.ts"
import { bodyOf, changesOf, type Draft, editDraft, fieldOfProblem, newDraft, type Pending } from "./draft.ts"
import type { SettingsFile } from "./fields.ts"
import { canSave, savedPhrase, stillStoredPhrase } from "./form.ts"
import { keyFor, pendingAfter, type Random } from "./key.ts"
import { NO_RULES, type RuleBook } from "./rules.ts"
import type { SaveOutcome, StillStored } from "./save.ts"

// The refusal of the last save. field is the key of the setting that the
// server named, or null for a problem with no field of this form, such as
// already-refused. The form shows it under its field, or above the form.
export type Refusal = { field: string | null; problem: Problem }

// The parts of the form that a save changes.
export type FormState = {
  draft: Draft
  conflicts: readonly Conflict[]
  // The last save gave no outcome, and its key waits on the draft.
  unknown: boolean
}

// A save that can start: the draft with its pending save, the pending save
// with the key and the body to send, and the ETag for If-Match.
export type SaveRequest = { draft: Draft; pending: Pending; etag: string }

// Every outcome but aborted. After aborted the page has gone, so nothing
// changes.
export type Settled = Exclude<SaveOutcome, { kind: "aborted" }>

export type AfterSave = FormState & {
  refusal: Refusal | null
  // The form reads its file again: after saved, so the server stays the
  // source of truth, and after conflict, so the merge runs.
  readAgain: boolean
  notices: Notice[]
}

// The save that "Save changes" starts, or null when the form cannot save: no
// read, no tag for If-Match, no change, a field that does
// not parse, or a conflict that waits for a pick. The key is the key of the
// pending save while the body stays the same.
export function saveRequest(draft: Draft | null, conflicts: readonly Conflict[], random?: Random): SaveRequest | null {
  if (draft === null || draft.etag === undefined || waiting(conflicts).length > 0) return null
  const changes = changesOf(draft)
  if (!canSave(draft, changes)) return null
  const body = bodyOf(changes.changes)
  const pending = { key: keyFor(draft.pending, body, random), body }
  return { draft: { ...draft, pending }, pending, etag: draft.etag }
}

// The form after the outcome of the save that sent this pending save. state
// is the form when the answer came, so an edit made during the save stays.
// `rules` gives the default that a null of the body put back, so the form
// shows it until the read again.
export function afterSave(
  file: SettingsFile,
  state: FormState,
  sent: Pending,
  outcome: Settled,
  rules: RuleBook = NO_RULES,
): AfterSave {
  const draft: Draft = { ...state.draft, pending: pendingAfter(outcome, sent) }
  const known = { ...state, draft, unknown: false, refusal: null, readAgain: false, notices: [] }
  switch (outcome.kind) {
    case "saved":
      return {
        draft: savedDraft(draft, sent.body, outcome.revision, rules),
        conflicts: [],
        unknown: false,
        refusal: null,
        readAgain: true,
        notices: [
          { kind: "saved", phrase: savedPhrase(outcome.revision), revision: outcome.revision },
          ...stillStoredNotices(outcome.stillStored),
          ...restartNotices(outcome.waits),
        ],
      }
    case "refused": {
      const field = outcome.replay ? null : fieldOfProblem(file, outcome.problem)
      return { ...known, refusal: { field: field?.key ?? null, problem: outcome.problem } }
    }
    case "conflict":
      // The read runs the merge, and its toast says that another change came
      // first.
      return { ...known, readAgain: true }
    case "unknown":
      return { ...known, unknown: true, notices: [{ kind: "failed", problem: outcome.problem }] }
    case "failed":
      // The key stays, and so does the line of a save before with no answer.
      return { ...known, unknown: state.unknown, notices: [{ kind: "failed", problem: outcome.problem }] }
  }
}

// One info toast when settings of node.toml wait for a restart after the
// save: "1 saved setting waits for a restart of the server." The list is of
// the revision that runs, so it can hold a setting of an earlier save.
export function restartNotices(waits: readonly string[] | undefined): Notice[] {
  const count = waits?.length ?? 0
  return count === 0 ? [] : [{ kind: "info", phrase: { key: "settings.waitsRestart", values: { count } } }]
}

// The info toasts of still_stored, one for each entry.
export function stillStoredNotices(entries: readonly StillStored[]): Notice[] {
  return entries.map((entry) => ({ kind: "info", phrase: stillStoredPhrase(entry) }))
}

// The draft after saved, until the read again answers. The base takes the
// saved values and the new revision, so the form shows the values that the
// server took. Applied carries no tag, and no code builds one from a
// revision (ADR-029). So the draft has no tag, and the form cannot save
// until the read again gives it one. An edit made during the save stays
// when it differs from the saved value. A null of the body put the setting
// back to its default, so base takes the default of the rules: the read again
// then gives the same value, and the merge finds no conflict.
function savedDraft(draft: Draft, body: SettingsBody, revision: number, rules: RuleBook): Draft {
  const saved = Object.fromEntries(
    Object.entries(body).map(([key, value]) => [key, value === null ? (rules.get(key)?.initial ?? null) : value]),
  )
  let next: Draft = { ...newDraft({ ...draft.base, ...saved }, undefined), revision }
  for (const [key, input] of Object.entries(draft.edits)) next = editDraft(next, key, input)
  return next
}
