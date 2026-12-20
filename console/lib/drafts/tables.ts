// The three settings of server.toml that are lists of tables: the forwards of
// a suffix, [[forward]], the negative trust anchors,
// [[negative_trust_anchor]], and the rules of who can transfer a zone,
// [[zones.transfer.allow]]. A PATCH sends the whole list, and a read sent
// back as it came is no change. The form edits one entry at a time in a
// dialog. A test holds the members to the schemas Forward,
// NegativeTrustAnchor and TransferAllow of tests/fixtures/openapi.json.

import { inputsEdited } from "../form-close.ts"
import { formatHourOfDate } from "../format.ts"
import type { Phrase } from "../phrase.ts"

export type TableKey = "forward" | "negative_trust_anchor" | "zones.transfer.allow"

// `time` is a date and a time of the browser, which the entry holds in UTC.
export type MemberKind = "text" | "list" | "choice" | "switch" | "time"

export type Member = {
  key: string
  kind: MemberKind
  // The entry cannot go without it.
  required?: true
  choices?: readonly string[]
  // The value of the server where the entry leaves the member out.
  fallback?: string | boolean
}

export const TABLE_MEMBERS: Record<TableKey, readonly Member[]> = {
  forward: [
    { key: "suffix", kind: "text", required: true },
    { key: "to", kind: "list", required: true },
    { key: "dnssec", kind: "choice", choices: ["validate", "insecure"], fallback: "validate" },
    { key: "note", kind: "text" },
    { key: "rebind_protection", kind: "switch", fallback: true },
  ],
  negative_trust_anchor: [
    { key: "suffix", kind: "text", required: true },
    { key: "until", kind: "time", required: true },
    { key: "note", kind: "text" },
    { key: "probe", kind: "switch", fallback: true },
  ],
  // A rule names its networks, its keys, its pins, or more than one, so
  // none is required alone, and entryOf asks for one of them. `encrypted`
  // asks for TLS or QUIC, and it is never a rule alone.
  "zones.transfer.allow": [
    { key: "from", kind: "list" },
    { key: "key", kind: "list" },
    { key: "client_certificate", kind: "list" },
    { key: "encrypted", kind: "switch", fallback: false },
  ],
}

export function isTableKey(key: string): key is TableKey {
  return Object.hasOwn(TABLE_MEMBERS, key)
}

export type Entry = Readonly<Record<string, unknown>>

// The inputs of the dialog, by member: text for a text, a choice and a
// time, one line for each entry of a list, and a boolean for a switch.
export type EntryInputs = Record<string, string | boolean>

// The entries of a table value. Anything that is not an object goes.
export function entriesOf(value: unknown): Entry[] {
  return Array.isArray(value)
    ? value.filter((entry): entry is Entry => typeof entry === "object" && entry !== null && !Array.isArray(entry))
    : []
}

// The inputs of one entry, or of a new one with no entry.
export function entryInputs(table: TableKey, entry: Entry = {}): EntryInputs {
  const inputs: EntryInputs = {}
  for (const member of TABLE_MEMBERS[table]) {
    const value = entry[member.key]
    switch (member.kind) {
      case "switch":
        inputs[member.key] = typeof value === "boolean" ? value : member.fallback === true
        break
      case "list":
        inputs[member.key] = Array.isArray(value) ? value.map(String).join("\n") : ""
        break
      case "choice":
        inputs[member.key] = typeof value === "string" ? value : String(member.fallback ?? "")
        break
      case "time":
        inputs[member.key] = typeof value === "string" ? localTime(value) : ""
        break
      default:
        inputs[member.key] = typeof value === "string" ? value : ""
    }
  }
  return inputs
}

export type Built = { ok: true; entry: Entry } | { ok: false; errors: Record<string, Phrase> }

// True when the form hides the note: a forward that is validated takes no
// note, so "Done" sends it with an empty note.
export function hidesNote(table: TableKey, inputs: EntryInputs): boolean {
  return table === "forward" && inputs.dnssec === "validate"
}

// True when the entry form holds a change that "Done" puts in the entry, so
// a close asks first. A note that the form hides does not count:
// "Done" does not send it.
export function entryEdited(table: TableKey, opened: EntryInputs, inputs: EntryInputs): boolean {
  return inputsEdited(opened, hidesNote(table, inputs) ? { ...inputs, note: opened.note ?? "" } : inputs)
}

// The entry of the inputs. It starts from the entry that the dialog opened,
// so a member that the console does not know stays. An empty text or list
// leaves its member out, and so does a switch or a choice at the value of
// the server that the entry did not hold. The read answers a member that the
// file leaves out as null, and an empty input keeps that null, so an entry
// that the user did not change equals the read. An end that names the same
// instant as before keeps its text, seconds and all. A required member that
// is empty gives an error under its input. The server checks the rest.
export function entryOf(table: TableKey, inputs: EntryInputs, before: Entry = {}): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  for (const member of TABLE_MEMBERS[table]) {
    const value = memberValue(member, inputs[member.key])
    const old = before[member.key]
    const kept = old !== undefined && old !== null
    if (member.required && value === undefined) errors[member.key] = { key: "settings.table.required", values: {} }
    if (sameInstant(member, value, old)) {
      entry[member.key] = old
    } else if (value === undefined || (value === member.fallback && !kept)) {
      // A member that the read gave as null stays null, so the entry still
      // equals the read. The server leaves out a member sent as null.
      if (old === null) entry[member.key] = null
      else delete entry[member.key]
    } else {
      entry[member.key] = value
    }
  }
  if (table === "zones.transfer.allow" && isEmptyRule(entry)) {
    errors.from = { key: "settings.table.ruleNeedsOne", values: {} }
  }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// A rule with no network, no key and no pin names nobody. `encrypted` alone
// would allow every client over TLS or QUIC, so the server refuses it too.
function isEmptyRule(rule: Entry): boolean {
  const { networks, keys, pins } = ruleParts(rule)
  return networks.length === 0 && keys.length === 0 && pins.length === 0
}

// The networks, the keys and the pins of a rule of who can transfer a zone,
// and whether it asks for TLS or QUIC. A member that is not a list, such as
// the null of GET /api/server for a member that the file leaves out, gives
// no entry.
export function ruleParts(rule: Entry): { networks: string[]; keys: string[]; pins: string[]; encrypted: boolean } {
  const list = (value: unknown) => (Array.isArray(value) ? value.map(String) : [])
  return {
    networks: list(rule.from),
    keys: list(rule.key),
    pins: list(rule.client_certificate),
    encrypted: rule.encrypted === true,
  }
}

// The words of one rule, one phrase for each condition, in the order of the
// rule: its networks, its keys, its pins, then "only over TLS or QUIC". The
// first phrase names the rule as `form` asks: "From ..." for a row, "The
// rule from ..." for a review, and "Edit the rule from ..." for the title of
// its dialog. Each later phrase starts with ", ", so the phrases read as one
// line. The networks, the keys and the pins are each joined with ", ", and
// `count` is the number of keys or of pins.
export type RuleWords = readonly Phrase[]

export function ruleWords(rule: Entry, form: "row" | "the" | "edit" = "row"): RuleWords {
  const { networks, keys, pins, encrypted } = ruleParts(rule)
  const words = RULE_WORDS[form]
  const parts: Phrase[] = []
  if (networks.length > 0) parts.push({ key: words.from, values: { networks: networks.join(", ") } })
  if (keys.length > 0) {
    const key = parts.length === 0 ? words.key : "settings.table.ruleAndKey"
    parts.push({ key, values: { keys: keys.join(", "), count: keys.length } })
  }
  if (pins.length > 0) {
    const key = parts.length === 0 ? words.pin : "settings.table.ruleAndPin"
    parts.push({ key, values: { pins: pins.join(", "), count: pins.length } })
  }
  // A rule that names none, which the server refuses, still has a name.
  if (parts.length === 0) parts.push({ key: words.from, values: { networks: "" } })
  if (encrypted) parts.push({ key: "settings.table.ruleEncrypted", values: {} })
  return parts
}

const RULE_WORDS = {
  row: { from: "settings.table.ruleFrom", key: "settings.table.ruleKey", pin: "settings.table.rulePin" },
  the: { from: "settings.table.theRule", key: "settings.table.theRuleKey", pin: "settings.table.theRulePin" },
  edit: {
    from: "settings.table.editTitle.zones.transfer.allow",
    key: "settings.table.editRuleKey",
    pin: "settings.table.editRulePin",
  },
} as const

// The title of the dialog of an entry: "Edit the forward of home.lan." by
// the name of the entry, and for a rule the words of its conditions, such as
// "Edit the rule from 192.0.2.53, signed with the key xfr.example".
export function entryTitle(table: TableKey, entry: Entry): readonly Phrase[] {
  if (table === "zones.transfer.allow") return ruleWords(entry, "edit")
  return [{ key: `settings.table.editTitle.${table}`, values: { suffix: entryName(table, entry) } }]
}

// The name of an entry, for the labels of Edit and Remove: the suffix of a
// forward or of an anchor, and the networks, the keys and then the pins of a
// rule, joined with ", ", so two rules of the same networks and other keys
// have two names.
export function entryName(table: TableKey, entry: Entry): string {
  if (table === "zones.transfer.allow") {
    const { networks, keys, pins } = ruleParts(entry)
    return [...networks, ...keys, ...pins].join(", ")
  }
  return String(entry.suffix ?? "")
}

// One line that says what an entry does, under its name. A forward names
// where its names go, and an anchor the time that it ends. A rule gives
// null: its row is one line, the words of ruleWords.
export function entrySummary(table: TableKey, entry: Entry): Phrase | null {
  if (table === "zones.transfer.allow") return null
  if (table === "forward") {
    const to = Array.isArray(entry.to) ? entry.to.map(String).join(", ") : ""
    const key = entry.dnssec === "insecure" ? "settings.table.forwardInsecure" : "settings.table.forwardTo"
    return { key, values: { to } }
  }
  const until = typeof entry.until === "string" ? Date.parse(entry.until) : Number.NaN
  return Number.isNaN(until)
    ? { key: "settings.table.untilUnknown", values: {} }
    : { key: "settings.table.until", values: { time: formatHourOfDate(until) } }
}

function sameInstant(member: Member, value: unknown, old: unknown): boolean {
  if (member.kind !== "time" || typeof value !== "string" || typeof old !== "string") return false
  const ms = Date.parse(value)
  return !Number.isNaN(ms) && ms === Date.parse(old)
}

function memberValue(member: Member, input: string | boolean | undefined): unknown {
  if (member.kind === "switch") return input === true
  const text = typeof input === "string" ? input.trim() : ""
  if (member.kind === "list") {
    const lines = text
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line !== "")
    return lines.length > 0 ? lines : undefined
  }
  if (text === "") return undefined
  return member.kind === "time" ? utcTime(text) : text
}

// "2026-10-25T18:00:00Z" as the value of a datetime-local input in the zone
// of the browser, such as "2026-10-25T14:00", with the seconds where they
// are not zero. A text that is not a time gives an empty input, and the
// required error then asks for a time.
function localTime(text: string): string {
  const ms = Date.parse(text)
  if (Number.isNaN(ms)) return ""
  const date = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, "0")
  const seconds = date.getSeconds() === 0 ? "" : `:${pad(date.getSeconds())}`
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}${seconds}`
}

// The value of a datetime-local input, a time of the browser, in UTC with
// seconds, as the server writes it: "2026-10-25T18:00:00Z". A text that is
// not a time goes as it is, and the server refuses it by name.
function utcTime(text: string): string {
  const ms = new Date(text).getTime()
  return Number.isNaN(ms) ? text : new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z")
}
