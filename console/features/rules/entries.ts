// The members of a [[block]] or [[allow]] name and of a [[regex]] pattern of
// blocking.toml, the inputs of the dialog of a pattern, the entry that it
// gives back, and the filter of the rows. The dialog of a name is in the core
// (lib/blocking/names.ts). A test holds the members to the
// schemas BlockingEntry and BlockingRegex of tests/fixtures/openapi.json. The
// design is in docs/03-filter/04-rules.md (ADR-040).

import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { type Built, putMember as put, textOf, typed } from "../../lib/blocking/names.ts"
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

// The choices of the action or the answer of a pattern: the words of the
// console, then the word of the entry where it is none of them, such as a
// word of a newer server. The form shows that word by its own name, and a
// save keeps it. An empty word is the answer of the group, which the form
// names itself.
export type PatternChoice = { value: string; known: boolean }

export function patternChoices(words: readonly string[], value: string): PatternChoice[] {
  const choices = words.map((word) => ({ value: word, known: true }))
  return value === "" || words.includes(value) ? choices : [...choices, { value, known: false }]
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

// True when the form of a pattern holds something other than what it opened
// with, so a close asks first (ADR-049). A change that the user takes back is
// no change: a switch to "Allow" and back, or a group checked off and on,
// also where the group goes back to another place in the list.
export function patternEdited(opened: PatternInputs, now: PatternInputs): boolean {
  const { groups: before, ...rest } = opened
  const { groups: after, ...others } = now
  const sameGroups = before.every((group) => after.includes(group)) && after.every((group) => before.includes(group))
  return !sameGroups || (Object.keys(rest) as (keyof typeof rest)[]).some((key) => rest[key] !== others[key])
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

// The refusal that a list shows above its rows, or null. A refusal whose
// key names a row of `rows`, the rows of the list, shows under that row. If
// "Find a name" hides the row, so that `shown` does not hold it, the words
// of the server show above the list instead (ADR-040.6). A refusal of
// another list, or with no key, gives null, because that list or the page
// shows it (refusalAbove).
export function hiddenRefusal<R extends { key: string | null }>(
  refusal: R | null,
  rows: readonly Keyed[],
  shown: readonly Keyed[],
): R | null {
  const key = refusal?.key ?? null
  if (key === null || !rows.some((row) => row.key === key)) return null
  return shown.some((row) => row.key === key) ? null : refusal
}

function empty(text: string): string | undefined {
  const trimmed = text.trim()
  return trimmed === "" ? undefined : trimmed
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string") : []
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
