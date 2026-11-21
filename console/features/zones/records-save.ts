// The state of the records draft of a zone page around a save, as pure
// functions: the draft, the review, the line of moved records and the line of
// no answer. The hook calls them and only runs their effects: the toast, the
// read again and the way back to the list. The design is in
// docs/06-serve/01-zones.md, under "Change the records" (ADR-038).
import type { Problem } from "../../lib/api/problem.ts"
import type { RecordLine, RecordsChanged } from "../../lib/api/zones.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Random } from "../../lib/drafts/key.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import { sameValue } from "../../lib/drafts/values.ts"
import {
  changeBody,
  currentRow,
  type Dropped,
  dropReplacedNotes,
  dropStale,
  emptyDraft,
  type RecordsRead,
  withRowDialog,
  withRowNotes,
  type RecordsDraft,
  type RecordsSave,
  recordsSave,
} from "./records-draft.ts"
import type { NoteFields } from "./notes.ts"
import { recordsPendingAfter, recordsStep } from "./records-outcome.ts"

// The words of the server in the review, and the id of the change that they
// name, or null for words above the list.
export type ReviewShown = { problem: Problem | null; edit: string | null }

export type RecordsState = {
  draft: RecordsDraft
  // The review is open.
  open: boolean
  shown: ReviewShown
  // The records changed since their read, and the page read them again.
  moved: boolean
  // The last save gave no answer, and its key waits on the draft.
  unknown: boolean
  // The changes that a read dropped: an edit of a record that another change
  // turned off, or a new TTL of a set that no record serves. The review names
  // each one.
  dropped: readonly Dropped[]
  // The latest read of the records, for the off state of a row and for a new
  // TTL that no record keeps.
  read: RecordsRead | null
}

// What the page does after a save, besides the new state.
export type RecordsEffect = {
  toast: { kind: "saved"; phrase: Phrase; description: Phrase | null } | { kind: "info"; phrase: Phrase } | null
  notice: Notice | null
  // Read the zone and its records again.
  reload: boolean
  // The zone is gone: go back to the list.
  leave: boolean
}

const NOTHING_SHOWN: ReviewShown = { problem: null, edit: null }
const NO_EFFECT: RecordsEffect = { toast: null, notice: null, reload: false, leave: false }

export function initialRecords(): RecordsState {
  return {
    draft: emptyDraft(),
    open: false,
    shown: NOTHING_SHOWN,
    moved: false,
    unknown: false,
    dropped: [],
    read: null,
  }
}

// The state with the review open or closed. A closed review drops the words
// of the server, because they belong to the body that it sent.
export function withReview(state: RecordsState, open: boolean): RecordsState {
  return open ? { ...state, open } : { ...state, open, shown: NOTHING_SHOWN }
}

// The save that "Save changes" starts, with its state, or null where the
// draft cannot save. The lines of the last answer go.
export function startSave(
  state: RecordsState,
  etag: string | undefined,
  random?: Random,
): { state: RecordsState; save: RecordsSave } | null {
  const save = recordsSave(state.draft, etag, random)
  if (save === null) return null
  return {
    state: { ...state, draft: save.draft, shown: NOTHING_SHOWN, moved: false, unknown: false, dropped: [] },
    save,
  }
}

// The state and the effect after the outcome of `save`. `state` is the state
// when the save started, because the open review lets no edit in.
export function afterSave(
  state: RecordsState,
  save: RecordsSave,
  outcome: SentOutcome<RecordsChanged>,
  name: string,
): { state: RecordsState; effect: RecordsEffect } {
  const draft = { ...state.draft, pending: recordsPendingAfter(outcome, save.draft.pending) }
  const step = recordsStep(outcome, name, save.origins)
  const closed = { ...state, draft, open: false, shown: NOTHING_SHOWN }
  switch (step.kind) {
    case "aborted":
      return { state: { ...state, draft }, effect: NO_EFFECT }
    case "saved": {
      const toast =
        step.tone === "info"
          ? { kind: "info" as const, phrase: step.phrase }
          : { kind: "saved" as const, phrase: step.phrase, description: step.description }
      return { state: { ...closed, draft: emptyDraft() }, effect: { ...NO_EFFECT, toast, reload: true } }
    }
    case "review":
      return {
        state: {
          ...state,
          draft,
          open: true,
          shown: { problem: step.problem, edit: step.edit },
          unknown: step.unknown,
        },
        effect: NO_EFFECT,
      }
    case "moved":
      return { state: { ...closed, moved: true }, effect: { ...NO_EFFECT, reload: true } }
    case "gone":
      return { state: closed, effect: { ...NO_EFFECT, notice: step.notice, leave: true } }
    case "toast":
      return { state: closed, effect: { ...NO_EFFECT, notice: step.notice, reload: step.reload !== null } }
  }
}

// The state after a read of the records: it keeps the read, and the changes
// that the read makes stale go, each named in the review (dropStale).
export function withRead(state: RecordsState, read: RecordsRead): RecordsState {
  const { draft, dropped } = dropStale(state.draft, read)
  if (dropped.length === 0) return { ...state, read }
  return { ...state, read, draft, dropped: [...state.dropped, ...dropped] }
}

// The state for the read that the page shows, set in the render that shows
// it. So a save never sends the tag of one read with a draft that the read
// made stale. The read that the state holds already gives the same state,
// so the render that sets it ends. So does no read, as for a stub zone.
export function withShownRead(state: RecordsState, read: RecordsRead | null): RecordsState {
  return read === null || read === state.read ? state : withRead(state, read)
}

// The draft after the Edit dialog of a row, with the off state of the latest
// read, so a record that another change turned off gets no edit. `notes` are
// the comment and the expiry time of the dialog, or null where it has none.
export function withRowEdit(
  state: RecordsState,
  row: RecordLine,
  data: string,
  ttl: string,
  notes: NoteFields | null,
): RecordsState {
  return withDraft(state, (draft) => withRowDialog(draft, currentRow(state.read, row), data, ttl, notes, state.read))
}

// The draft after "Edit comment" of a row: its notes alone (withRowNotes).
export function withRowNotesEdit(state: RecordsState, row: RecordLine, notes: NoteFields): RecordsState {
  return withDraft(state, (draft) => withRowNotes(draft, row, notes))
}

// The state after a change of the draft. A replace that the change adds drops
// the change of the notes of each row that leaves, and the review names it
// (dropReplacedNotes).
export function withDraft(state: RecordsState, change: (draft: RecordsDraft) => RecordsDraft): RecordsState {
  const { draft, dropped } = dropReplacedNotes(change(state.draft), state.read)
  return dropped.length === 0 ? { ...state, draft } : { ...state, draft, dropped: [...state.dropped, ...dropped] }
}

// "Discard": the draft and the lines go. Where a save with no answer kept its
// key, it can have landed, so the page reads the records again.
export function discard(state: RecordsState): { state: RecordsState; reload: boolean } {
  return { state: { ...initialRecords(), read: state.read }, reload: state.draft.pending !== null }
}

// True while the line of no answer stays: until the next save, or an edit
// that changes the body that the save sent.
export function unknownShown(state: RecordsState): boolean {
  const { pending } = state.draft
  return state.unknown && pending !== null && sameValue(changeBody(state.draft).body, pending.body)
}
