// The rules of a settings form that are not one value and not one save: the
// draft after each read, the count of changes, and the settings that the
// table does not know. The design is in docs/04-server/01-forms.md, under
// "The form".

import type { Phrase } from "../phrase.ts"
import { type Changes, type Draft, newDraft, revisionOf } from "./draft.ts"
import { fieldsOf, type SettingsFile } from "./fields.ts"
import { mergeAfterConflict, type MergePhrase, mergePhrase } from "./merge.ts"
import type { StillStored } from "./save.ts"
import { type Answer, flatten } from "./values.ts"

export type AfterRead = {
  draft: Draft
  // The settings that both sides changed to different values. Each waits
  // for a pick of the user.
  conflicts: string[]
  // The toast of the merge, when the read gave a newer revision and the
  // draft has edits.
  toast: MergePhrase | null
}

// A setting of the answer that the table does not know, with its value.
export type OtherSetting = { key: string; value: unknown }

// The draft after a read of the file. The first read, and a read with no
// edits, only give a new base. A read with edits keeps them on top of the
// new read, by the rule of the merge after a conflict. If the revision
// changed and some edits stay, the toast of the merge shows. When the merge
// drops every edit, because the newer revision holds the same values, no
// change is kept and no toast shows. The pending save stays while edits
// stay, so a save of the same body sends the same key.
export function afterRead(draft: Draft | null, answer: Answer, etag: string | undefined): AfterRead {
  const theirs = flatten(answer)
  if (draft === null || Object.keys(draft.edits).length === 0) {
    return { draft: newDraft(theirs, etag), conflicts: [], toast: null }
  }
  const merged = mergeAfterConflict(draft.base, theirs, draft.edits)
  const hasEdits = Object.keys(merged.edits).length > 0
  const next: Draft = { base: theirs, etag, edits: merged.edits, pending: hasEdits ? draft.pending : null }
  const before = revisionOf(draft.etag)
  const revision = revisionOf(etag)
  const changed = hasEdits && revision !== null && revision !== before
  return {
    draft: next,
    conflicts: merged.conflicts,
    toast: changed ? mergePhrase(revision, merged.conflicts.length) : null,
  }
}

// The count of the save bar and of the leave guard: each edit, also one that
// does not parse yet, because a leave would lose it too.
export function changeCount(draft: Draft): number {
  return Object.keys(draft.edits).length
}

// The settings of the flat answer that no field of the file holds, in the
// order of the answer. A newer server can add a setting. The form shows each
// one read-only, in "Other settings".
export function otherSettings(flat: Readonly<Record<string, unknown>>, file: SettingsFile): OtherSetting[] {
  const known = new Set(fieldsOf(file).map((field) => field.key))
  return Object.entries(flat)
    .filter(([key]) => !known.has(key))
    .map(([key, value]) => ({ key, value }))
}

// "Review and save" and "Save changes" wait for a draft that can save: a
// read with a revision for If-Match, at least one change, and no field that
// does not parse. A read with no ETag cannot save, because the server needs
// the revision that the form read.
export function canSave(draft: Draft, changes: Changes): boolean {
  return draft.etag !== undefined && changes.changes.length > 0 && Object.keys(changes.errors).length === 0
}

// The toast after a save: "Changes saved as revision 42".
export function savedPhrase(revision: number): Phrase {
  return { key: "settings.savedAs", values: { revision } }
}

// The row of a revision on the History page, for "Show in History".
export function historyHref(revision: number): string {
  return `/settings/history/?revision=${revision}`
}

// The info toast of one entry of still_stored: the query log still holds
// the names or the addresses of some rows, after a save turned off the
// setting that writes them. A column that the console does not know keeps
// its name.
export function stillStoredPhrase(entry: StillStored): Phrase {
  if (entry.column !== "name" && entry.column !== "client") {
    return { key: "settings.stillStored.other", values: { column: entry.column } }
  }
  if (entry.rows === null || entry.rows === undefined) {
    return { key: `settings.stillStored.${entry.column}Some`, values: {} }
  }
  return { key: `settings.stillStored.${entry.column}`, values: { count: entry.rows } }
}

// How the review list shows one value. A switch says "On" or "Off". No
// value, an empty list and an empty text say "Not set": an empty address,
// such as metrics_listen = "", turns the setting off. A list shows its
// entries, one on each line.
export type ReviewShape =
  | { kind: "switch"; on: boolean }
  | { kind: "notSet" }
  | { kind: "list"; entries: string[] }
  | { kind: "text"; text: string }

export function reviewShape(value: unknown): ReviewShape {
  if (typeof value === "boolean") return { kind: "switch", on: value }
  if (value === null || value === undefined || value === "") return { kind: "notSet" }
  if (Array.isArray(value)) {
    return value.length === 0 ? { kind: "notSet" } : { kind: "list", entries: value.map((entry) => String(entry)) }
  }
  return { kind: "text", text: String(value) }
}
