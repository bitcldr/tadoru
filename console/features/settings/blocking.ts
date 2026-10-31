// The rules of the Blocking page that tie one setting of blocking.toml to
// another. The two addresses show only while the draft holds the mode
// `address`, and a mode away from it puts null in each address that holds a
// value, because the server refuses an address with another mode
// (ADR-040.7). A mode back to `address` takes those nulls out again, so the
// read comes back. The upper limit of min_refresh_minutes is refresh_hours of
// the draft times 60. Other files have no such rule. The design is in
// docs/03-filter/05-blocking-settings.md.

import { type Draft, editDraft } from "../../lib/drafts/draft.ts"
import { fieldsOf, type Field, type SettingsFile } from "../../lib/drafts/fields.ts"
import type { AfterRead } from "../../lib/drafts/form.ts"
import { mergeNotice } from "../../lib/drafts/merge.ts"
import { type Input, valueOf } from "../../lib/drafts/values.ts"

const ADDRESSES = ["block_v4", "block_v6"] as const

// The keys of the Blocking page: the single settings of blocking.toml,
// without the four lists that the Blocklists and Rules pages change.
export const BLOCKING_SCOPE: readonly string[] = fieldsOf("blocking").map((field) => field.key)

// The draft after one input of the user, with the rule of the addresses.
export function editInDraft(
  file: SettingsFile,
  draft: Draft,
  key: string,
  input: Input,
  fields: readonly Field[],
): Draft {
  const edited = editDraft(draft, key, input)
  // An address that the user sets is no longer the rule's to put back.
  const own = { ...edited, ruled: (edited.ruled ?? []).filter((name) => name !== key) }
  return settleDraft(file, own, fields, key)
}

// The read after the rule: the settled draft, the conflicts whose edits
// stay, and the notice of the merge with that count. A read whose edits the
// rule all took out gives no notice.
export function settleRead(file: SettingsFile, read: AfterRead, fields: readonly Field[]): AfterRead {
  const draft = settleDraft(file, read.draft, fields)
  const conflicts = read.conflicts.filter((key) => Object.hasOwn(draft.edits, key))
  const revision = draft.revision
  const notices =
    read.notices.length === 0 || Object.keys(draft.edits).length === 0 || revision === null
      ? []
      : [mergeNotice(revision, conflicts.length)]
  return { draft, conflicts, notices }
}

// The draft with the rule of the addresses, wherever the draft changed: an
// edit, a read and its merge, or a pick. `changed` names the setting that
// changed, where one did. A mode that is not `address` puts null in each
// address that holds a value, and records it in `ruled`. A mode that
// `changed` back to `address` takes out each null that the rule put there,
// and keeps a null that the user chose.
export function settleDraft(file: SettingsFile, draft: Draft, fields: readonly Field[], changed?: string): Draft {
  if (file !== "blocking") return draft
  let next = draft
  let ruled = draft.ruled ?? []
  const address = valueIn(next, fields, "mode") === "address"
  for (const key of ADDRESSES) {
    const edit = next.edits[key]
    const read = next.base[key] ?? null
    if (address) {
      if (changed === "mode" && ruled.includes(key) && edit === null && read !== null) {
        next = editDraft(next, key, inputOfRead(read))
      }
      if (changed === "mode") ruled = ruled.filter((name) => name !== key)
    } else if (edit !== null && (edit !== undefined || read !== null)) {
      next = editDraft(next, key, null)
      if (read !== null && !ruled.includes(key)) ruled = [...ruled, key]
    }
  }
  return ruled.length === 0 && next.ruled === undefined ? next : { ...next, ruled }
}

// The fields that the form shows for the draft: no address while the mode is
// not `address`, apart from a field in `keep`, such as one in conflict or
// refused. The upper limit of min_refresh_minutes comes from the draft.
export function fieldsInDraft(
  file: SettingsFile,
  fields: readonly Field[],
  draft: Draft,
  keep: readonly string[] = [],
): readonly Field[] {
  if (file !== "blocking") return fields
  const hidden = hiddenKeys(file, fields, draft)
  const hours = refreshHours(draft, fields)
  return fields
    .filter((field) => !hidden.includes(field.key) || keep.includes(field.key))
    .map((field) => (field.key === "min_refresh_minutes" && hours !== null ? { ...field, most: hours * 60 } : field))
}

// The keys that the rule hides for the draft.
export function hiddenKeys(file: SettingsFile, fields: readonly Field[], draft: Draft): string[] {
  if (file !== "blocking" || valueIn(draft, fields, "mode") === "address") return []
  return [...ADDRESSES]
}

// refresh_hours of the draft where it is within its limits, else of the
// read, else its default.
function refreshHours(draft: Draft, fields: readonly Field[]): number | null {
  const field = fields.find((entry) => entry.key === "refresh_hours")
  if (field === undefined) return null
  const within = (value: unknown): value is number =>
    typeof value === "number" &&
    (field.least === undefined || value >= field.least) &&
    (field.most === undefined || value <= field.most)
  const input = draft.edits.refresh_hours
  const parsed = input === undefined || input === null ? null : valueOf(field, input)
  if (parsed?.ok && within(parsed.value)) return parsed.value
  const read = draft.base.refresh_hours
  if (input !== null && within(read)) return read
  return within(field.initial) ? field.initial : null
}

// The value that the draft holds for a setting: the edit where it parses,
// else the read. "Use the default" and an empty read give the default of
// the schema.
function valueIn(draft: Draft, fields: readonly Field[], key: string): unknown {
  const field = fields.find((entry) => entry.key === key)
  if (field === undefined) return undefined
  const input = draft.edits[key]
  const parsed = input === undefined ? null : valueOf(field, input)
  const value = parsed?.ok ? parsed.value : (draft.base[key] ?? null)
  return value ?? field.initial
}

function inputOfRead(value: unknown): Input {
  return typeof value === "string" ? value : String(value)
}
