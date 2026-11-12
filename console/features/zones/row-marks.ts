// The marks of the rows of the records table: the word at the end of a row
// with a change, and the lines whose pages "Changes on pages" names. The
// design is in docs/06-serve/01-zones.md ("Change the records") and
// 05-replace-and-notes.md ("Replace the records on the page"). The component
// calls `t` with the word, so this file gives no English.
import { type RecordEdit, type RecordsDraft, type RecordsRead, replacedLines, rowEdits } from "./records-draft.ts"

// The mark of a row: the key of its word, whether it is struck through, and
// what its "Undo" takes back: the change of the row, or the replace of its
// set.
export type RowMark = { word: string; struck: boolean; undo: "row" | "replace" }

const WORDS: Record<Exclude<RecordEdit["kind"], "add">, string> = {
  remove: "zones.edit.removed",
  edit: "zones.edit.changed",
  turnOff: "zones.edit.turningOff",
  turnOn: "zones.edit.turningOn",
  notes: "zones.edit.changed",
}

// The mark of a row from its change, else from a replace that removes it. A
// change of its own wins, because its line names the row and keeps it out of
// the replace. Null for a row with neither.
export function rowMark(edit: RecordEdit | undefined, replaced: boolean): RowMark | null {
  if (edit !== undefined && edit.kind !== "add") {
    return { word: WORDS[edit.kind], struck: edit.kind === "remove", undo: "row" }
  }
  return replaced ? { word: "zones.replaceSet.replaced", struck: true, undo: "replace" } : null
}

// The lines that a change of the draft names or that a replace removes, by
// their record, so "Changes on pages" names each page that holds one.
export function changedLines(draft: RecordsDraft, read: RecordsRead | null): ReadonlySet<string> {
  const lines = new Set(rowEdits(draft).keys())
  for (const line of replacedLines(draft, read)) lines.add(line.record)
  return lines
}
