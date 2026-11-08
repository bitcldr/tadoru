// The settings in conflict after a merge, and the pick of the user for each
// one. A field in conflict shows "Your value" and "Value of revision 43",
// and the save waits until each conflict has a pick. The design is in
// docs/04-server/01-forms.md, under "The merge after a conflict".

import type { Phrase } from "../phrase.ts"
import { type Draft, editDraft } from "./draft.ts"
import { FIELDS } from "./fields.ts"
import { rowsOfInput } from "./access.ts"
import type { Field } from "./fields.ts"
import { type Input, valueOf, type ValueShape } from "./values.ts"

// "mine" keeps the edit of the user. "theirs" takes the value of the newer
// revision, which is the base of the draft.
export type Choice = "mine" | "theirs"

export type Conflict = {
  key: string
  // The input of the user. It stays here after a pick of theirs, so the
  // user can pick it again.
  mine: Input
  // The revision of the read that gave the conflict.
  revision: number | null
  // null while the conflict waits for a pick.
  pick: Choice | null
}

const ORDER = new Map(FIELDS.map((field, index) => [field.key, index]))

// The conflicts after a read. keys are the conflicts of the merge of this
// read, and each one waits for a new pick. An old conflict stays with its
// pick while the user still has a reason to see it: a pick of theirs, or an
// edit that is still in the draft. A read that leaves no edit leaves no
// conflict. The result is in the order of the table.
export function conflictsAfterRead(old: readonly Conflict[], keys: readonly string[], draft: Draft): Conflict[] {
  const edits = draft.edits
  if (Object.keys(edits).length === 0) return []
  const revision = draft.revision
  const fresh = keys
    .filter((key) => Object.hasOwn(edits, key))
    .map((key): Conflict => ({ key, mine: edits[key] as Input, revision, pick: null }))
  const kept = old.filter(
    (entry) => !keys.includes(entry.key) && (entry.pick === "theirs" || Object.hasOwn(edits, entry.key)),
  )
  return [...fresh, ...kept].sort((a, b) => (ORDER.get(a.key) ?? 0) - (ORDER.get(b.key) ?? 0))
}

// The draft and the conflicts after a pick. The pick of mine puts the input
// of the user back as an edit. The pick of theirs removes the edit, so the
// field shows the value of the newer revision. A key with no conflict
// changes nothing.
export function pickValue(
  draft: Draft,
  conflicts: readonly Conflict[],
  key: string,
  pick: Choice,
): { draft: Draft; conflicts: readonly Conflict[] } {
  const entry = conflicts.find((conflict) => conflict.key === key)
  if (entry === undefined) return { draft, conflicts }
  let next = draft
  if (pick === "mine") {
    next = editDraft(draft, key, entry.mine)
  } else if (Object.hasOwn(draft.edits, key)) {
    const edits = { ...draft.edits }
    delete edits[key]
    next = { ...draft, edits, pending: Object.keys(edits).length === 0 ? null : draft.pending }
  }
  return { draft: next, conflicts: conflicts.map((conflict) => (conflict === entry ? { ...entry, pick } : conflict)) }
}

// The conflicts after the user types in a field in conflict. The new input
// is the value of the user, and it counts as a pick of it.
export function editConflict(conflicts: readonly Conflict[], key: string, input: Input): readonly Conflict[] {
  if (!conflicts.some((conflict) => conflict.key === key)) return conflicts
  return conflicts.map((conflict) => (conflict.key === key ? { ...conflict, mine: input, pick: "mine" } : conflict))
}

// The keys of the conflicts that wait for a pick.
export function waiting(conflicts: readonly Conflict[]): string[] {
  return conflicts.filter((conflict) => conflict.pick === null).map((conflict) => conflict.key)
}

// The line of the save bar while a conflict waits: "Pick a value for 1
// setting first".
export function pickFirstPhrase(count: number): Phrase | null {
  return count === 0 ? null : { key: "settings.pickFirst", values: { count } }
}

// What "Your value" shows: the value that the save would send. An input that
// does not parse shows as it was typed. For an access list, that is the line
// of each row with an address, "Allow" or "Deny" by the choice of the row
// and the entry as typed, not the JSON text of the draft. So an allow row
// with a typed ! shows as "Allow !10.1.0.0/16", and the shape carries the
// lines, because the value cannot say which row is which.
export type Shown = { value: unknown; shape?: ValueShape }

export function mineShown(field: Field, mine: Input): Shown {
  const parsed = valueOf(field, mine)
  if (parsed.ok) return { value: parsed.value }
  if (field.kind !== "access" || typeof mine !== "string") return { value: mine }
  const lines = rowsOfInput(mine)
    .filter((row) => row.entry.trim() !== "")
    .map((row) => ({
      key: row.deny ? "settings.access.line.deny" : "settings.access.line.allow",
      values: { entry: row.entry },
    }))
  return { value: mine, shape: { kind: "access", lines } }
}
