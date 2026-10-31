// The members of a [[block]] or [[allow]] name and of a [[regex]] pattern of
// blocking.toml, the inputs of their dialogs, the entries that the dialogs
// give back, and the filter of the rows. A test holds the members to the
// schemas BlockingEntry and BlockingRegex of tests/fixtures/openapi.json. The
// design is in docs/03-filter/04-rules.md (ADR-040).

import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Entry, Keyed } from "../../lib/drafts/list-changes.ts"

export type RuleList = "block" | "allow" | "regex"

export type MemberKind = "text" | "choice" | "switch" | "list"

export type RuleMember = {
  key: string
  kind: MemberKind
  required?: true
  choices?: readonly string[]
  // The default of the schema, where the entry leaves the member out.
  fallback?: string | boolean
  // The most characters of a text.
  max?: number
}

export const NAME_MEMBERS: readonly RuleMember[] = [
  { key: "name", kind: "text", required: true, max: 253 },
  { key: "note", kind: "text" },
]

// With no mode, the answer of the group applies.
export const MODES = ["zero", "nodata", "nxdomain", "address"] as const

export const PATTERN_MEMBERS: readonly RuleMember[] = [
  { key: "pattern", kind: "text", required: true, max: 1024 },
  { key: "action", kind: "choice", choices: ["block", "allow"], fallback: "block" },
  { key: "invert", kind: "switch", fallback: false },
  { key: "mode", kind: "choice", choices: MODES },
  { key: "block_v4", kind: "text" },
  { key: "block_v6", kind: "text" },
  { key: "qtype", kind: "list" },
  { key: "groups", kind: "list" },
  { key: "note", kind: "text" },
]

export type Built = { ok: true; entry: Entry } | { ok: false; errors: Record<string, Phrase> }

export type NameInputs = { name: string; note: string }

// `mode` is empty for the answer of the group. `qtype` holds one query type
// on each line, and `groups` the checked groups.
export type PatternInputs = {
  pattern: string
  action: string
  invert: boolean
  mode: string
  block_v4: string
  block_v6: string
  qtype: string
  groups: string[]
  note: string
}

export function nameInputs(entry: Entry = {}): NameInputs {
  return { name: textOf(entry.name), note: textOf(entry.note) }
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
  if (name === "") errors.name = phrase("settings.table.required")
  else if (same) entry.name = name
  else if (holds(removed, name)) errors.name = phrase("rules.dialog.nameRemoved")
  else if (holds(taken, name)) errors.name = phrase("rules.dialog.nameTaken")
  else entry.name = name
  put(entry, "note", typed(inputs.note), undefined, before?.note, false)
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// The line of the dialog of a name that the other list holds too, or null.
// An allowed name wins over every block.
export function otherListLine(list: "block" | "allow", name: string, other: readonly string[]): Phrase | null {
  const shown = name.trim()
  if (shown === "" || !holds(other, shown)) return null
  return { key: list === "block" ? "rules.dialog.allowWins" : "rules.dialog.blockedToo", values: { name: shown } }
}

export function patternInputs(entry: Entry = {}): PatternInputs {
  return {
    pattern: textOf(entry.pattern),
    action: textOf(entry.action) || "block",
    invert: entry.invert === true,
    mode: textOf(entry.mode),
    block_v4: textOf(entry.block_v4),
    block_v6: textOf(entry.block_v6),
    qtype: strings(entry.qtype).join("\n"),
    groups: strings(entry.groups),
    note: textOf(entry.note),
  }
}

// A change of the action. The inputs keep the mode and the addresses, so a
// switch to "Allow" and back loses nothing. patternOf leaves them out of an
// allow rule, because the server refuses them there.
export function withAction(inputs: PatternInputs, action: string): PatternInputs {
  return { ...inputs, action }
}

// A change of the mode. The inputs keep the addresses, and patternOf leaves
// them out of the entry for a mode other than `address`.
export function withMode(inputs: PatternInputs, mode: string): PatternInputs {
  return { ...inputs, mode }
}

// The entry of a pattern. It starts from the entry that the dialog opened,
// so a member that the console does not know stays. An empty member goes
// out, or stays null where the read gave null, so an entry that the user
// did not change equals the read. A switch or a choice at its default stays
// as the entry wrote it, and a new entry leaves it out. A pattern that the
// draft added (`added`) has no read to equal, so on each edit it leaves out
// each member at its default. An allow rule takes no mode and no address,
// and only the mode `address` takes an address. No groups and no types
// leave out the key, for every group and every type. The pattern and the
// note go as the user typed them. The server checks the rest, such as the
// count of the types: it reads a type by its name or its number, which the
// console does not know.
export function patternOf(inputs: PatternInputs, before?: Entry, added = false): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  const pattern = typed(inputs.pattern)
  if (pattern === undefined) errors.pattern = phrase("settings.table.required")
  else entry.pattern = pattern
  const types = typesOf(inputs.qtype)
  const allow = inputs.action === "allow"
  const mode = allow ? undefined : empty(inputs.mode)
  const address = mode === "address"
  const values: Record<string, unknown> = {
    action: empty(inputs.action),
    invert: inputs.invert,
    mode,
    block_v4: address ? empty(inputs.block_v4) : undefined,
    block_v6: address ? empty(inputs.block_v6) : undefined,
    qtype: types.length > 0 ? types : undefined,
    groups: inputs.groups.length > 0 ? [...inputs.groups] : undefined,
    note: typed(inputs.note),
  }
  for (const member of PATTERN_MEMBERS) {
    if (member.key === "pattern") continue
    put(entry, member.key, values[member.key], member.fallback, before?.[member.key], added)
  }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// The groups of GET /api/clients in the dialog of a pattern: loading, their names, or the problem
// of the read.
export type Groups = { kind: "loading" } | { kind: "read"; names: string[] } | { kind: "failed"; problem: Problem }

// The groups from the state of the read of the devices. A read with data gives the names, also
// where a later read failed. A failed read with no data gives its problem.
export function shownGroups(read: { data: DevicePolicy | undefined; error: Problem | null }): Groups {
  if (read.data !== undefined) return { kind: "read", names: read.data.groups.map((group) => group.name) }
  if (read.error !== null) return { kind: "failed", problem: read.error }
  return { kind: "loading" }
}

// The groups that the dialog of a pattern offers: those of GET /api/clients,
// in their order, then each group that the entry names and the read does not
// hold, so it stays checked. Where the read failed (`read` null), only the
// groups that the entry names.
export function groupChoices(read: readonly string[] | null, named: readonly string[]): string[] {
  const known = read ?? []
  return [...known, ...named.filter((name) => !known.includes(name))]
}

// The groups after a check box changed. They follow the order of `choices`,
// so a group checked off and on again goes back to its place.
export function toggleGroup(choices: readonly string[], named: readonly string[], name: string, on: boolean): string[] {
  const next = new Set(named)
  if (on) next.add(name)
  else next.delete(name)
  return [...choices.filter((group) => next.has(group)), ...[...next].filter((group) => !choices.includes(group))]
}

// The query types of the text, one on each line. A type named twice stays,
// so an entry that the user did not change equals the read.
export function typesOf(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

// The text that names an entry: its name, or its pattern. The review and
// the question of a removal use it.
export function entryText(list: RuleList): (entry: Entry) => string {
  const key = list === "regex" ? "pattern" : "name"
  return (entry) => textOf(entry[key])
}

// The rows whose name or pattern, or note, holds the text, in any case. An
// empty text keeps every row.
export function filterRows<T extends Keyed>(rows: readonly T[], list: RuleList, text: string): readonly T[] {
  const needle = text.trim().toLowerCase()
  if (needle === "") return rows
  const named = entryText(list)
  return rows.filter(
    (row) => named(row.entry).toLowerCase().includes(needle) || textOf(row.entry.note).toLowerCase().includes(needle),
  )
}

// Set one member: `value` is undefined where the input is empty.
function put(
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

function holds(names: readonly string[], name: string): boolean {
  const wanted = bare(name)
  return names.some((other) => bare(other) === wanted)
}

function bare(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "")
}

function empty(text: string): string | undefined {
  const trimmed = text.trim()
  return trimmed === "" ? undefined : trimmed
}

// The text as the user typed it, or undefined where it holds only spaces.
function typed(text: string): string | undefined {
  return text.trim() === "" ? undefined : text
}

function textOf(value: unknown): string {
  return typeof value === "string" ? value : ""
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string") : []
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
