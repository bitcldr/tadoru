// The rules of a settings form that are not one value and not one save: the
// draft after each read, the count of changes, and the settings that the
// table does not know.

import type { Notice } from "../feedback/toast.ts"
import type { Phrase } from "../phrase.ts"
import { type Changes, type Draft, newDraft, withoutLayoutEdits } from "./draft.ts"
import { fieldsOf, type SettingsFile } from "./fields.ts"
import { mergeAfterConflict, mergeNotice } from "./merge.ts"
import type { StillStored } from "./save.ts"
import { type Answer, flatten } from "./values.ts"

export type AfterRead = {
  draft: Draft
  // The settings that both sides changed to different values. Each waits
  // for a pick of the user.
  conflicts: string[]
  // The toast of the merge, when the read gave a newer revision and the
  // draft has edits. Else none.
  notices: Notice[]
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
    return { draft: newDraft(theirs, etag), conflicts: [], notices: [] }
  }
  const merged = mergeAfterConflict(draft.base, theirs, draft.edits)
  const hasEdits = Object.keys(merged.edits).length > 0
  const next: Draft = { ...newDraft(theirs, etag), edits: merged.edits, pending: hasEdits ? draft.pending : null }
  const revision = next.revision
  // Two tags differ also where a restore brings a revision number back with
  // a new record. The draft after a save has no tag, so it compares the
  // revision of the save.
  const moved =
    draft.etag !== undefined && next.etag !== undefined ? next.etag !== draft.etag : revision !== draft.revision
  const changed = hasEdits && revision !== null && moved
  return {
    draft: next,
    conflicts: merged.conflicts,
    notices: changed ? [mergeNotice(revision, merged.conflicts.length)] : [],
  }
}

// The keys of the settings that the draft changes: each edit, also one that
// does not parse yet, because a leave would lose it too. An edit of the
// layout of an access list alone changes nothing, so it is not here. The
// count of the save bar and of the leave guard, the marks of the tabs and
// the mark of a field all read it.
export function changedKeys(draft: Draft): string[] {
  return Object.keys(withoutLayoutEdits(draft).edits)
}

export function changeCount(draft: Draft): number {
  return changedKeys(draft).length
}

// The members of an answer that are no field of a form and no other setting:
// the four lists of blocking.toml, which the Blocklists page and the Rules
// page change, and gate_defaults, which the server only reports. The form of a
// source shows its numbers.
const KNOWN: Partial<Record<SettingsFile, readonly string[]>> = {
  blocking: ["source", "block", "allow", "regex", "gate_defaults"],
}

// The settings of the flat answer that no field of the file holds, in the
// order of the answer. A newer server can add a setting. The form shows each
// one read-only, in "Other settings". The members of KNOWN are known too.
export function otherSettings(flat: Readonly<Record<string, unknown>>, file: SettingsFile): OtherSetting[] {
  const known = new Set([...fieldsOf(file).map((field) => field.key), ...(KNOWN[file] ?? [])])
  return Object.entries(flat)
    .filter(([key]) => !known.has(key))
    .map(([key, value]) => ({ key, value }))
}

// "Review and save" and "Save changes" wait for a draft that can save: a
// tag of a read for If-Match, at least one change, and no field that does
// not parse. A draft with no tag cannot save: a read with no ETag, and a
// draft after a save until its read again answers.
export function canSave(draft: Draft, changes: Changes): boolean {
  return draft.etag !== undefined && changes.changes.length > 0 && Object.keys(changes.errors).length === 0
}

// The toast after a save: "Changes saved as revision 42".
export function savedPhrase(revision: number): Phrase {
  return { key: "settings.savedAs", values: { revision } }
}

// The link target of the row of a revision on the Audit page, for "Show in
// Audit". The search is plain text, as in the address.
export function revisionHref(revision: number) {
  return { to: "/settings/audit/", search: { tab: "revisions", revision: String(revision) } } as const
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
