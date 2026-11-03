// What the edits of the Rules page need from the draft of its three lists:
// the names that a dialog cannot take, the names of the other list, the
// groups of the review, the list of a key and the marks of the tabs. The
// design is in docs/03-filter/04-rules.md (ADR-040, ADR-043).

import type { ListChange } from "../../lib/drafts/list-changes.ts"
import { draftOf, entryChanges, type ListsState, rowsOf } from "../../lib/drafts/lists-draft.ts"
import type { TabMark } from "../../lib/drafts/tabs.ts"
import { takesDone } from "../../lib/form-close.ts"
import { entryText, type RuleList } from "./entries.ts"
import { RULE_TABS } from "./view.ts"

// What "Done" of a form of the Rules page does: add an entry to its list, or
// change the entry of its key. `open` is the open form, or null while no
// form is open, also while a drawer slides out. "Done" of a form that is not
// the open one does nothing: the form of a name takes the blocked and the
// allowed names, and the form of a pattern takes the patterns.
export type RuleDone = { kind: "add"; list: RuleList } | { kind: "edit"; list: RuleList; key: string }

export function ruleDone(open: { list: RuleList; key: string } | null, form: "name" | "pattern"): RuleDone | null {
  const mine = open !== null && (open.list === "regex") === (form === "pattern")
  if (open === null || !takesDone(mine)) return null
  return open.key === "new" ? { kind: "add", list: open.list } : { kind: "edit", list: open.list, key: open.key }
}

// The names that a new or edited name of the list cannot take: each name of
// the draft and each removed name, apart from the one that the dialog edits.
export function takenNames(state: ListsState, list: RuleList, key: string | null): string[] {
  const text = entryText(list)
  return rowsOf(state, list)
    .filter((row) => row.key !== key)
    .map((row) => text(row.entry))
}

// The names of the list that the draft struck out. A dialog that gets one of
// them points to its "Undo".
export function removedNames(state: ListsState, list: RuleList): string[] {
  const text = entryText(list)
  return rowsOf(state, list)
    .filter((row) => row.mark === "removed")
    .map((row) => text(row.entry))
}

// The names of the other list of a name, as the draft holds them: the
// allowed names for a blocked name, and the blocked names for an allowed one.
export function otherNames(state: ListsState, list: "block" | "allow"): string[] {
  const other = list === "block" ? "allow" : "block"
  return draftOf(state, other).list.map((item) => entryText(other)(item.entry))
}

export type ReviewGroup = { list: RuleList; title: string; changes: ListChange[] }

// The changes of the review, by list, in the order of the tabs. A list with
// no change has no group.
export function reviewGroups(state: ListsState): ReviewGroup[] {
  return RULE_TABS.map((tab) => ({ list: tab.id, title: tab.label, changes: entryChanges(state, tab.id) })).filter(
    (group) => group.changes.length > 0,
  )
}

// The list whose rows hold the key, or null.
export function listOfKey(state: ListsState, key: string): RuleList | null {
  return RULE_TABS.find((tab) => rowsOf(state, tab.id).some((row) => row.key === key))?.id ?? null
}

// The mark of each tab with an error, a conflict or a change. One tab shows
// one mark: the refusal of an entry of the list first, then a read that
// waits for a pick, then a change.
export function ruleTabMarks(state: ListsState): Partial<Record<RuleList, TabMark>> {
  const refused = state.refusal?.key == null ? null : listOfKey(state, state.refusal.key)
  const marks: Partial<Record<RuleList, TabMark>> = {}
  for (const tab of RULE_TABS) {
    if (tab.id === refused) marks[tab.id] = "error"
    else if (draftOf(state, tab.id).theirs !== null) marks[tab.id] = "conflict"
    else if (entryChanges(state, tab.id).length > 0) marks[tab.id] = "changed"
  }
  return marks
}
