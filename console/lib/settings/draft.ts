// The draft of a settings form: the copy that the form read, the edits of the
// user, and the last save with no known outcome. From these come the changes,
// the body of the PATCH, the review list and the field of a problem. The
// design is in docs/04-server/01-forms.md, under "The draft".

import type { Problem } from "../api/problem.ts"
import type { SettingsBody, SettingValue } from "../api/settings.ts"
import type { Phrase } from "../phrase.ts"
import { FIELDS, type Field, type SettingsFile } from "./fields.ts"
import { type Input, inputOf, sameValue, valueOf } from "./values.ts"

// The save whose outcome is not known yet. A save of the same body sends the
// same key again, so the change never applies twice (ADR-016). The body of a
// rollback is the revision that it rolls back to.
export type Pending<Body = SettingsBody> = { key: string; body: Body }

export type Draft = {
  // The flat copy of the answer that the form shows, from flatten.
  base: Readonly<Record<string, unknown>>
  // The ETag of that read, such as "41" with its quotes.
  etag: string | undefined
  // The input of the user, by setting name. Only a key that changes its
  // value is here.
  edits: Readonly<Record<string, Input>>
  pending: Pending | null
}

// One row of the review list.
export type Change = { key: string; old: unknown; new: SettingValue; restart: boolean }

export type Changes = { changes: Change[]; errors: Record<string, Phrase> }

const EDITABLE = new Map(FIELDS.filter((field) => !field.readOnly).map((field) => [field.key, field]))

export function newDraft(base: Readonly<Record<string, unknown>>, etag: string | undefined): Draft {
  return { base, etag, edits: {}, pending: null }
}

// The draft after one input of the user. An input that gives the value of
// base again is no change, and an empty input on a null value is no change
// too, because the console never sends a null (C6). A key with no editable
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

// One change for each edit, in the order of the table. An input that does
// not parse gives a field error and no change.
export function changesOf(draft: Draft): Changes {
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
    if (sameValue(parsed.value, old)) continue
    changes.push({ key: field.key, old, new: parsed.value, restart: field.restart })
  }
  return { changes, errors }
}

// The body of the PATCH: only the changed keys, a [zones] setting by its
// dotted name. The form never sends back the whole answer.
export function bodyOf(changes: readonly Change[]): SettingsBody {
  return Object.fromEntries(changes.map((change) => [change.key, change.new]))
}

// The line above the review list when some changes wait for a restart of the
// server. With none, there is no line.
export function restartPhrase(changes: readonly Change[]): Phrase | null {
  const count = changes.filter((change) => change.restart).length
  return count === 0 ? null : { key: "settings.restartLine", values: { count } }
}

// The field of the setting name in a problem of the server, such as
// max_retries, forwarders[2] or zones.retry. An index at the end goes. Only a
// field of the file of the form counts: a check across both files can refuse
// a save of node.toml with a setting of server.toml, and that refusal shows
// above the form. A problem that names another file gives null too. A name
// that no editable field of the file holds, such as forward[0].to, gives
// null.
export function fieldOfProblem(file: SettingsFile, problem: Pick<Problem, "setting" | "file">): Field | null {
  const { setting } = problem
  if (setting === undefined) return null
  if (problem.file !== undefined && problem.file.split("/").pop() !== `${file}.toml`) return null
  const field = EDITABLE.get(setting.replace(/\[\d+\]$/, ""))
  return field !== undefined && field.file === file ? field : null
}

// The ETag of a revision, as the server gives it and as If-Match sends it:
// 41 gives "41".
export function etagOf(revision: number): string {
  return `"${revision}"`
}

// The revision of an ETag: "41" gives 41. A tag that is not a number gives
// null.
export function revisionOf(etag: string | undefined): number | null {
  const match = /^"?(\d+)"?$/.exec(etag ?? "")
  return match === null ? null : Number(match[1])
}

function isNoChange(field: Field, old: unknown, input: Input): boolean {
  if (old === null || old === undefined) {
    return typeof input === "string" ? input.trim() === "" : input === inputOf(field, old)
  }
  const parsed = valueOf(field, input)
  return parsed.ok && sameValue(parsed.value, old)
}
