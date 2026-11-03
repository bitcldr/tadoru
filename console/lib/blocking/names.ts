// A blocked or allowed name of blocking.toml, as its dialog takes it: the
// inputs, the entry that the dialog gives back, and the line about the other
// list. The Rules page and the path panel of the query log both use the
// dialog (components/forms/name-dialog.tsx, ADR-048). The design is in
// docs/03-filter/04-rules.md (ADR-040).

import type { Entry } from "../drafts/list-changes.ts"
import type { Phrase } from "../phrase.ts"

export type Built = { ok: true; entry: Entry } | { ok: false; errors: Record<string, Phrase> }

export type NameInputs = { name: string; note: string }

export function nameInputs(entry: Entry = {}): NameInputs {
  return { name: textOf(entry.name), note: textOf(entry.note) }
}

// What the form of a name opens with: the entry that it edits, or else the
// name that the query log fills in, or else nothing.
export function nameOpened(entry: Entry | undefined, start?: string): NameInputs {
  return nameInputs(entry ?? (start === undefined ? undefined : { name: start }))
}

// True when the form of a name holds something other than what it opened
// with, so a close asks first (ADR-049). A change that the user takes back
// is no change.
export function nameEdited(opened: NameInputs, now: NameInputs): boolean {
  return opened.name !== now.name || opened.note !== now.note
}

// The entry of a name. `taken` holds the other names of its list, and
// `removed` those of them that the draft struck out, whose error points to
// their "Undo". A name differs from another only by its letters, not by
// their case or a trailing dot. The server checks the rest.
export function nameEntryOf(
  inputs: NameInputs,
  taken: readonly string[],
  before?: Entry,
  removed: readonly string[] = [],
): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  const name = inputs.name.trim()
  // An edit that keeps its name, in any case, is not a second name.
  const same = before !== undefined && bare(name) === bare(textOf(before.name))
  if (name === "") errors.name = { key: "settings.table.required", values: {} }
  else if (same) entry.name = name
  else if (holds(removed, name)) errors.name = { key: "rules.dialog.nameRemoved", values: {} }
  else if (holds(taken, name)) errors.name = { key: "rules.dialog.nameTaken", values: {} }
  else entry.name = name
  putMember(entry, "note", typed(inputs.note), undefined, before?.note, false)
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// The line of the dialog of a name that the other list holds too, or null.
// An allowed name wins over every block.
export function otherListLine(list: "block" | "allow", name: string, other: readonly string[]): Phrase | null {
  const shown = name.trim()
  if (shown === "" || !holds(other, shown)) return null
  return { key: list === "block" ? "rules.dialog.allowWins" : "rules.dialog.blockedToo", values: { name: shown } }
}

// Set one member of an entry: `value` is undefined where the input is empty.
// A value at its default (`fallback`) goes out where the read had none, or
// where the draft added the entry. A member that the read gave as null stays
// null, so an entry that the user did not change equals the read.
export function putMember(
  entry: Record<string, unknown>,
  key: string,
  value: unknown,
  fallback: unknown,
  old: unknown,
  added: boolean,
): void {
  const leaveOut = value === undefined || (value === fallback && (added || old === undefined || old === null))
  if (leaveOut) {
    if (old === null && !added) entry[key] = null
    else delete entry[key]
  } else if (JSON.stringify(value) !== JSON.stringify(old)) {
    entry[key] = value
  }
}

// The text as the user typed it, or undefined where it holds only spaces.
export function typed(text: string): string | undefined {
  return text.trim() === "" ? undefined : text
}

export function textOf(value: unknown): string {
  return typeof value === "string" ? value : ""
}

function holds(names: readonly string[], name: string): boolean {
  const wanted = bare(name)
  return names.some((other) => bare(other) === wanted)
}

function bare(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "")
}
