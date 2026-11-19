// The draft of a settings form: the copy that the form read, the edits of the
// user, and the last save with no known outcome. From these come the changes,
// the body of the PATCH, the review list and the field of a problem. The
// design is in docs/04-server/01-forms.md, under "The draft".

import type { Problem } from "../api/problem.ts"
import type { SettingsBody, SettingValue } from "../api/settings.ts"
import type { Phrase } from "../phrase.ts"
import { FIELDS, type Field, type SettingsFile } from "./fields.ts"
import { NO_RULES, type RuleBook } from "./rules.ts"
import { type Input, inputOf, sameSetting, sameValue, valueOf } from "./values.ts"

// The save whose outcome is not known yet. A save of the same body sends the
// same key again, so the change never applies twice (ADR-016). The body of a
// rollback is the revision that it rolls back to.
export type Pending<Body = SettingsBody> = { key: string; body: Body }

export type Draft = {
  // The flat copy of the answer that the form shows, from flatten.
  base: Readonly<Record<string, unknown>>
  // The ETag of that read, which If-Match sends back as it came, such as
  // "41.9f86d081884c7d659a2feaa0c55ad015" with its quotes. The tag is
  // opaque: no code builds one (ADR-029). Undefined after a save until the
  // read again answers, and for a read with no ETag. The form cannot save
  // without it.
  etag: string | undefined
  // The revision of base, for the merge and the toasts: the revision of
  // the tag of the read, or the revision of a save until its read again.
  revision: number | null
  // The input of the user, by setting name. Only a key that changes its
  // value is here.
  edits: Readonly<Record<string, Input>>
  pending: Pending | null
  // The key and the body of the last dry run of the review (ADR-036). The
  // check records nothing, so its key is free: a save of the same body takes
  // it, and the server answers the check as it answers that save. It never
  // replaces pending, so the key of a save with no answer stays (ADR-023).
  checked?: Pending | null
  // The settings that a rule of the form put back to null, such as an
  // address of blocking.toml under a mode that is not address. The rule
  // puts back only these, and never a null that the user chose.
  ruled?: readonly string[]
}

// One row of the review list.
export type Change = { key: string; old: unknown; new: SettingValue; restart: boolean }

export type Changes = { changes: Change[]; errors: Record<string, Phrase> }

const EDITABLE = new Map(FIELDS.filter((field) => !field.readOnly).map((field) => [field.key, field]))

export function newDraft(base: Readonly<Record<string, unknown>>, etag: string | undefined): Draft {
  // An empty tag is no tag, so the draft cannot save with it.
  const tag = etag === "" ? undefined : etag
  return { base, etag: tag, revision: revisionOf(tag), edits: {}, pending: null }
}

// The draft after one input of the user. An input that gives the value of
// base again is no change. An empty input on a null value is no change too:
// only "Use the default" sends a null (C6), and a null value has nothing to
// put back. A key with no editable
// field takes no edit. When no edit is left, the pending save goes too.
export function editDraft(draft: Draft, key: string, input: Input): Draft {
  const field = EDITABLE.get(key)
  if (field === undefined) return draft
  const edits = { ...draft.edits }
  if (isNoChange(field, draft.base[key], input)) {
    delete edits[key]
  } else {
    edits[key] = input
  }
  const pending = Object.keys(edits).length === 0 ? null : draft.pending
  return { ...draft, edits, pending }
}

// The draft with no edit of the layout alone: an edit of an access list
// whose value is the value of base, such as a new row with no address or a
// space after an entry. editDraft keeps such an edit, so the row stays on
// the screen while the user types. The count of the save bar leaves it out,
// because it changes nothing. A save drops it for the keys that it sent, and
// a merge for the keys that the newer revision changed, so `keys` names the
// settings to look at, and every setting where it is absent (decision 395).
// An edit that does not parse, such as a typed !, stays. When no edit is
// left, the pending save goes too.
export function withoutLayoutEdits(draft: Draft, keys?: readonly string[]): Draft {
  const edits = Object.fromEntries(
    Object.entries(draft.edits).filter(
      ([key, input]) => (keys !== undefined && !keys.includes(key)) || !layoutOnly(key, draft.base[key], input),
    ),
  )
  if (Object.keys(edits).length === Object.keys(draft.edits).length) return draft
  const pending = Object.keys(edits).length === 0 ? null : draft.pending
  return { ...draft, edits, pending }
}

function layoutOnly(key: string, old: unknown, input: Input): boolean {
  const field = EDITABLE.get(key)
  if (field?.kind !== "access" || input === null) return false
  const parsed = valueOf(field, input)
  return parsed.ok && sameValue(parsed.value, old ?? null)
}

// One change for each edit, in the order of the table. An input that does
// not parse gives a field error and no change. The rules of the schema mark
// the settings whose change can wait for a restart.
export function changesOf(draft: Draft, rules: RuleBook = NO_RULES): Changes {
  const changes: Change[] = []
  const errors: Record<string, Phrase> = {}
  for (const field of EDITABLE.values()) {
    const input = draft.edits[field.key]
    if (input === undefined) continue
    const parsed = valueOf(field, input)
    if (!parsed.ok) {
      errors[field.key] = parsed.problem
      continue
    }
    const old = draft.base[field.key] ?? null
    if (sameSetting(field, parsed.value, old)) continue
    changes.push({ key: field.key, old, new: parsed.value, restart: rules.get(field.key)?.restart ?? false })
  }
  return { changes, errors }
}

// The body of the PATCH: only the changed keys, a [zones] setting by its
// dotted name. The form never sends back the whole answer. A switch whose on
// is the default sends on as null, so the save takes its key out of the file.
// The change keeps true, so the review says "On".
export function bodyOf(changes: readonly Change[]): SettingsBody {
  return Object.fromEntries(changes.map((change) => [change.key, sentValue(change)]))
}

function sentValue({ key, new: value }: Change): SettingValue {
  return value === true && EDITABLE.get(key)?.onIsDefault === true ? null : value
}

// The line above the review list when some changes wait for a restart of the
// server. With none, there is no line.
export function restartPhrase(changes: readonly Change[]): Phrase | null {
  const count = changes.filter((change) => change.restart).length
  return count === 0 ? null : { key: "settings.restartLine", values: { count } }
}

// The field of the setting name in a problem of the server, such as
// max_retries, forwarders[2], forward[0].to or zones.retry. An index and
// all after it go, so a member of an entry names its table. Only a field of
// the file of the form counts: a check across both files can refuse a save
// of node.toml with a setting of server.toml, and that refusal shows above
// the form. A problem that names another file gives null too. A name that no
// editable field of the file holds gives null. A scope keeps only the fields
// of its keys: a member of an entry with the name of a single setting, such
// as mode of a pattern, is no field of the Rules page (ADR-040.6).
export function fieldOfProblem(
  file: SettingsFile,
  problem: Pick<Problem, "setting" | "file">,
  scope?: readonly string[],
): Field | null {
  const { setting } = problem
  if (setting === undefined) return null
  if (problem.file !== undefined && problem.file.split("/").pop() !== `${file}.toml`) return null
  const field = EDITABLE.get(setting.replace(/\[\d+\].*$/, ""))
  if (field === undefined || field.file !== file) return null
  return scope === undefined || scope.includes(field.key) ? field : null
}

// The revision that an ETag names, for the merge and the toasts alone:
// "41.9f86d081884c7d659a2feaa0c55ad015" gives 41. The server writes
// "<revision>.<record>", with 32 lowercase hexadecimal digits of the record
// (contract 2, ADR-029). Any other tag gives null, a bare revision such as
// "41" too. The server writes the revision as a u64, and Number rounds one
// above 2^53. The number is for display and comparison alone. The console
// never sends it back, and If-Match takes the tag as it came.
export function revisionOf(etag: string | undefined): number | null {
  const match = /^"(0|[1-9]\d*)\.[0-9a-f]{32}"$/.exec(etag ?? "")
  return match === null ? null : Number(match[1])
}

function isNoChange(field: Field, old: unknown, input: Input): boolean {
  // The rows of an access list stay as the user left them: a new row with
  // no address gives the value of the read, but it is still an edit.
  if (field.kind === "access") return input === inputOf(field, old)
  if (old === null || old === undefined) {
    if (input === null) return true
    return typeof input === "string" ? input.trim() === "" : input === inputOf(field, old)
  }
  const parsed = valueOf(field, input)
  return parsed.ok && sameSetting(field, parsed.value, old)
}
