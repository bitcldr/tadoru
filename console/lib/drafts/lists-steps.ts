// The steps of a draft of lists as one reducer: a read, each edit, a pick, the run of the check,
// and the save with its outcome. The rules are the pure functions of lists-draft.ts. This file
// adds the state around them: the keys that the draft made, the check that the review shows, and
// whether the review is open. useListsEdit of hooks/use-lists-edit.ts keeps the state with
// useReducer, and runs the requests and the toasts. A step makes no random value and reads no
// clock, so the same step on the same state always gives the same state (ADR-040, ADR-062).

import type { Result } from "../api/client.ts"
import type { CheckedChange } from "../api/settings.ts"
import type { Notice } from "../feedback/toast.ts"
import type { Check } from "./check.ts"
import type { Entry } from "./list-changes.ts"
import {
  addEntry,
  afterCheckClosed,
  afterListsSave,
  discardLists,
  editEntry,
  initialLists,
  type ListsFileName,
  type ListSpec,
  type ListsSave,
  type ListsState,
  listsCheckOf,
  moveEntry,
  pickList,
  removeEntry,
  undoRemove,
  withListsRead,
} from "./lists-draft.ts"
import type { SaveOutcome } from "./save.ts"

// The check that the review shows, and the key of the entry that a refusal names.
export type ShownCheck = { check: Check; key: string | null }

export type ListsEdit = {
  draft: ListsState
  // The keys of the entries are `<prefix>-<n>`. `made` is the last n, so each new entry, of a read,
  // an add or a pick, takes a key that no entry had.
  prefix: string
  made: number
  // The dry run of the open review. Null where the review is closed or the server has no dry run.
  check: ShownCheck | null
  // The review is open, so a read that lands runs the check again.
  reviewing: boolean
}

// The check and the save start from the hook, because their key is random. Each step takes the
// start that the hook made from the state before it.
export type ListsAction =
  | { kind: "read"; lists: Readonly<Record<string, readonly Entry[]>>; etag: string | undefined }
  | { kind: "add"; list: string; entry: Entry }
  | { kind: "edit"; list: string; key: string; entry: Entry }
  | { kind: "remove"; list: string; key: string }
  | { kind: "undo"; list: string; key: string }
  | { kind: "move"; list: string; key: string; step: -1 | 1 }
  | { kind: "pick"; list: string; choice: "mine" | "theirs" }
  | { kind: "discard" }
  | { kind: "check"; start: ListsSave | null }
  | { kind: "checked"; start: ListsSave; result: Result<CheckedChange> }
  | { kind: "close" }
  | { kind: "end" }
  | { kind: "save"; start: ListsSave }
  | { kind: "settle"; start: ListsSave; outcome: SaveOutcome }

// The state after a step, and the toasts that the step asks for.
export type ListsStep = { edit: ListsEdit; notices: Notice[] }

// The file is fixed for the life of the draft, and so are the specs and the prefix of the keys.
export function initialEdit(specs: readonly ListSpec[], file: ListsFileName, prefix: string): ListsEdit {
  return { draft: initialLists(specs, file), prefix, made: 0, check: null, reviewing: false }
}

export function listsStep(edit: ListsEdit, action: ListsAction): ListsStep {
  const { draft } = edit
  switch (action.kind) {
    case "read": {
      const { value, made } = withKeys(edit, (next) => withListsRead(draft, action.lists, action.etag, next))
      return { edit: { ...edit, draft: value.state, made }, notices: value.notices }
    }
    case "add": {
      const { value, made } = withKeys(edit, (next) => addEntry(draft, action.list, action.entry, next))
      return withDraft(edit, value, made)
    }
    case "edit":
      return withDraft(edit, editEntry(draft, action.list, action.key, action.entry))
    case "remove":
      return withDraft(edit, removeEntry(draft, action.list, action.key))
    case "undo":
      return withDraft(edit, undoRemove(draft, action.list, action.key))
    case "move":
      return withDraft(edit, moveEntry(draft, action.list, action.key, action.step))
    case "pick": {
      const { value, made } = withKeys(edit, (next) => pickList(draft, action.list, action.choice, next))
      return withDraft(edit, value, made)
    }
    case "discard":
      return withDraft(edit, discardLists(draft))
    // A draft that cannot save sends no check, and the review shows no line of a check.
    case "check": {
      const { start } = action
      if (start === null) return still({ ...edit, check: null, reviewing: true })
      return still({ ...edit, draft: start.state, check: { check: { kind: "checking" }, key: null }, reviewing: true })
    }
    case "checked": {
      const answer = listsCheckOf(action.start, action.result)
      return still({ ...edit, check: answer.check === null ? null : { check: answer.check, key: answer.key } })
    }
    // The review closed. A refusal of the check that names an entry goes to the row of that entry
    // (ADR-040.6).
    case "close":
      return still({ ...edit, draft: afterCheckClosed(draft, edit.check), check: null, reviewing: false })
    // The run of the check ends with the save, or with a read that leaves nothing to check. The
    // review stays open.
    case "end":
      return still(edit.check === null ? edit : { ...edit, check: null })
    case "save":
      return withDraft(edit, action.start.state)
    // The outcome starts from the state that the save sent. A closed page gives aborted, and
    // changes nothing. A save that worked closes the review.
    case "settle": {
      if (action.outcome.kind === "aborted") return still(edit)
      const after = afterListsSave(action.start.state, action.start, action.outcome)
      const reviewing = edit.reviewing && !saveDone(after.state)
      return { edit: { ...edit, draft: after.state, reviewing }, notices: after.notices }
    }
  }
}

// The reducer of useReducer: the state of listsStep, with no toasts.
export function nextLists(edit: ListsEdit, action: ListsAction): ListsEdit {
  return listsStep(edit, action).edit
}

// True where the review can close after a save: it worked, with no refusal, no line of no answer
// and no newer revision.
export function saveDone(state: ListsState): boolean {
  return state.refusal === null && !state.unknown && !state.stale
}

function still(edit: ListsEdit): ListsStep {
  return { edit, notices: [] }
}

// A step that leaves the draft as it was gives the same state, so React does not render again.
function withDraft(edit: ListsEdit, draft: ListsState, made = edit.made): ListsStep {
  return still(draft === edit.draft && made === edit.made ? edit : { ...edit, draft, made })
}

// Runs a rule that can make keys, and gives the last n that it made.
function withKeys<T>(edit: ListsEdit, run: (next: () => string) => T): { value: T; made: number } {
  let made = edit.made
  const next = () => {
    made += 1
    return `${edit.prefix}-${made}`
  }
  return { value: run(next), made }
}
