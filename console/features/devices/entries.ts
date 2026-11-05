// The members of a [[client]] and of a [[group]] of clients.toml, the inputs
// of the form of a device and of a group, the entry that each form gives
// back, and the checks of "Done". A test holds the members to the schemas
// ClientsClient and ClientsGroup of tests/fixtures/openapi.json. The design
// is in docs/03-filter/03-devices.md (ADR-062).

import { type Built, putMember, textOf } from "../../lib/blocking/names.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { DEFAULT_DEVICE } from "../../lib/query-rows.ts"

// `sources` is the word "all" or a list of ids.
export type MemberKind = "text" | "choice" | "switch" | "list" | "sources"

export type ClientsMember = {
  key: string
  kind: MemberKind
  required?: true
  choices?: readonly string[]
  // The default of the schema, where the entry leaves the member out.
  fallback?: boolean
  // The most characters of a text.
  max?: number
  // The most values of a list.
  most?: number
}

// The rule of the name of a device and of a group, and its most characters.
export const NAME_RULE = /^[a-z0-9-]+$/
export const NAME_MAX = 40
// The most values of a device, over its three lists together.
export const SELECTORS_MOST = 64
// The most names in each list of a group.
export const NAMES_MOST = 1000

// The group of a device that names none. The name that no device takes is
// DEFAULT_DEVICE of the query log.
export const DEFAULT_GROUP = "default"

// The answers to a blocked name. With no mode, the answer of blocking.toml
// applies.
export const MODES = ["zero", "nodata", "nxdomain", "address"] as const

export const DEVICE_MEMBERS: readonly ClientsMember[] = [
  { key: "name", kind: "text", required: true, max: NAME_MAX },
  { key: "group", kind: "text" },
  { key: "addresses", kind: "list", most: SELECTORS_MOST },
  { key: "subnets", kind: "list", most: SELECTORS_MOST },
  { key: "arrived_on", kind: "list", most: SELECTORS_MOST },
]

export const GROUP_MEMBERS: readonly ClientsMember[] = [
  { key: "name", kind: "text", required: true, max: NAME_MAX },
  { key: "sources", kind: "sources", required: true },
  { key: "blocking", kind: "switch", fallback: true },
  { key: "block", kind: "list", most: NAMES_MOST },
  { key: "allow", kind: "list", most: NAMES_MOST },
  { key: "mode", kind: "choice", choices: MODES },
  { key: "block_v4", kind: "text" },
  { key: "block_v6", kind: "text" },
  { key: "cname_blocking", kind: "switch" },
  { key: "canary", kind: "switch" },
  { key: "private_relay", kind: "choice", choices: ["allow", "block"] },
]

// The lists of a device and of a group, as text with one value on each line.
const SELECTORS = ["addresses", "subnets", "arrived_on"] as const
const NAMES = ["block", "allow"] as const

// `group` is `default` where the entry names none. Each list is text, one
// value on each line.
export type DeviceInputs = { name: string; group: string } & Record<(typeof SELECTORS)[number], string>

export function deviceInputs(entry: Entry = {}): DeviceInputs {
  return {
    name: textOf(entry.name),
    group: textOf(entry.group) || DEFAULT_GROUP,
    addresses: linesText(entry.addresses),
    subnets: linesText(entry.subnets),
    arrived_on: linesText(entry.arrived_on),
  }
}

// True when the form of a device holds something other than what it opened
// with, so a close asks first (ADR-049).
export function deviceEdited(opened: DeviceInputs, now: DeviceInputs): boolean {
  return (Object.keys(opened) as (keyof DeviceInputs)[]).some((key) => opened[key] !== now[key])
}

// The entry of a device. It starts from the entry that the form opened, so a
// member that the console does not know stays. `taken` holds the names of the
// other devices of the draft. The group `default` and an empty list go out of
// the entry, or stay as the read gave them, null, `default` or an empty list,
// so an entry that the user did not change equals the read. The server checks
// each address and each subnet, so the form does not parse them.
export function deviceOf(inputs: DeviceInputs, taken: readonly string[], before?: Entry): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  const name = inputs.name.trim()
  const refused = nameRefusal(name)
  if (refused !== null) errors.name = refused
  else if (name === DEFAULT_DEVICE) errors.name = phrase("devices.form.nameDefault")
  else if (taken.includes(name)) errors.name = phrase("devices.form.nameTaken")
  else entry.name = name
  const group = inputs.group.trim() || DEFAULT_GROUP
  const keepDefault = group !== DEFAULT_GROUP || before?.group === DEFAULT_GROUP
  putMember(entry, "group", keepDefault ? group : undefined, undefined, before?.group, false)
  let count = 0
  for (const key of SELECTORS) {
    const lines = linesOf(inputs[key])
    count += lines.length
    putMember(entry, key, listValue(lines, before?.[key]), undefined, before?.[key], false)
  }
  if (count === 0) errors.addresses = phrase("devices.form.noSelector")
  else if (count > SELECTORS_MOST) errors.addresses = { key: "devices.form.tooMany", values: { most: SELECTORS_MOST } }
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// `sources` is "all" or "named", with the checked ids in `named`, or "other"
// for a word of a later server, which the entry keeps as the read gave it. `mode` is
// empty for the answer of blocking.toml. A part of "More of the answer" is
// empty for "As blocking.toml says", or "yes" or "no". `private_relay` is
// empty, "block" or "allow", or a word of a later server as it came.
export type GroupInputs = {
  name: string
  blocking: boolean
  sources: "all" | "named" | "other"
  named: string[]
  block: string
  allow: string
  mode: string
  block_v4: string
  block_v6: string
  cname_blocking: string
  canary: string
  private_relay: string
}

export function groupInputs(entry: Entry = {}): GroupInputs {
  const sources = entry.sources
  return {
    name: textOf(entry.name),
    blocking: entry.blocking !== false,
    sources: Array.isArray(sources) ? "named" : typeof sources === "string" && sources !== "all" ? "other" : "all",
    named: strings(sources),
    block: linesText(entry.block),
    allow: linesText(entry.allow),
    mode: textOf(entry.mode),
    block_v4: textOf(entry.block_v4),
    block_v6: textOf(entry.block_v6),
    cname_blocking: yesNo(entry.cname_blocking),
    canary: yesNo(entry.canary),
    private_relay: textOf(entry.private_relay),
  }
}

// A change of the mode. The inputs keep the addresses, so a switch back to
// "Address" loses nothing, and groupOf leaves them out for another mode.
export function withMode(inputs: GroupInputs, mode: string): GroupInputs {
  return { ...inputs, mode }
}

// The ids that "Only these lists" offers: those of `source` of blocking.toml,
// in the order of that file, then each id that the entry names and the read
// does not hold, so it stays checked. Where the read failed (`read` null),
// only the ids that the entry names.
export function sourceChoices(read: readonly string[] | null, named: readonly string[]): string[] {
  const known = read ?? []
  return [...known, ...named.filter((id) => !known.includes(id))]
}

// The checked ids after a check box changed. They keep the order of the
// entry, and a newly checked id goes at the end.
export function toggleSource(named: readonly string[], id: string, on: boolean): string[] {
  if (!on) return named.filter((each) => each !== id)
  return named.includes(id) ? [...named] : [...named, id]
}

// True when the form of a group holds something other than what it opened
// with, so a close asks first (ADR-049). A change that the user takes back
// is no change, also a list checked off and on that comes back at another
// place. The checked lists count only where both say "Only these lists", and
// the two addresses only where both say "Address", because groupOf leaves
// them out otherwise.
export function groupEdited(opened: GroupInputs, now: GroupInputs): boolean {
  const { named: before, block_v4: v4, block_v6: v6, ...rest } = opened
  const { named: after, block_v4: nowV4, block_v6: nowV6, ...others } = now
  if ((Object.keys(rest) as (keyof typeof rest)[]).some((key) => rest[key] !== others[key])) return true
  if (opened.sources === "named" && !sameSet(before, after)) return true
  return opened.mode === "address" && (v4 !== nowV4 || v6 !== nowV6)
}

// The entry of a group. It starts from the entry that the form opened, so a
// member that the console does not know stays. A group of the read keeps its
// name (decision 156). A new group needs a name that no other group of the
// draft holds (`taken`), and not `default`, which is always there. An empty
// part goes out, or stays null where the read gave null, so an entry that the
// user did not change equals the read. Blocking on goes out of a new group.
// The ids keep the order of the read where the user checked the same ones,
// and a word of `sources` that a later server writes stays as it came.
// Only the mode `address` takes an address. The server checks the rest.
export function groupOf(inputs: GroupInputs, taken: readonly string[], before?: Entry): Built {
  const entry: Record<string, unknown> = { ...before }
  const errors: Record<string, Phrase> = {}
  if (before === undefined) {
    const name = inputs.name.trim()
    const refused = nameRefusal(name)
    if (refused !== null) errors.name = refused
    else if (name === DEFAULT_GROUP) errors.name = phrase("devices.form.groupDefault")
    else if (taken.includes(name)) errors.name = phrase("devices.form.groupTaken")
    else entry.name = name
  }
  const old = before?.sources
  let sources: unknown
  if (inputs.sources === "other") sources = typeof old === "string" ? old : "all"
  else if (inputs.sources === "all") sources = "all"
  else sources = Array.isArray(old) && sameSet(strings(old), inputs.named) ? old : [...inputs.named]
  putMember(entry, "sources", sources, undefined, old, false)
  putMember(entry, "blocking", inputs.blocking, true, before?.blocking, before === undefined)
  for (const key of NAMES) {
    const lines = linesOf(inputs[key])
    if (lines.length > NAMES_MOST) errors[key] = { key: "devices.form.tooManyNames", values: { most: NAMES_MOST } }
    putMember(entry, key, listValue(lines, before?.[key]), undefined, before?.[key], false)
  }
  const mode = inputs.mode.trim() || undefined
  const address = mode === "address"
  const v4 = address ? inputs.block_v4.trim() || undefined : undefined
  const v6 = address ? inputs.block_v6.trim() || undefined : undefined
  if (address && v4 === undefined && v6 === undefined) errors.block_v4 = phrase("devices.form.addressNeeded")
  const values: Record<string, unknown> = {
    mode,
    block_v4: v4,
    block_v6: v6,
    cname_blocking: booleanOf(inputs.cname_blocking),
    canary: booleanOf(inputs.canary),
    private_relay: inputs.private_relay.trim() || undefined,
  }
  for (const [key, value] of Object.entries(values)) putMember(entry, key, value, undefined, before?.[key], false)
  return Object.keys(errors).length > 0 ? { ok: false, errors } : { ok: true, entry }
}

// The values of a text field, one on each line, with no spaces at the ends
// and no empty line. A value named twice stays, and the server names it.
export function linesOf(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

// The error of a name that is empty or off the rule of the schema, or null.
function nameRefusal(name: string): Phrase | null {
  if (name === "") return phrase("settings.table.required")
  if (name.length > NAME_MAX || !NAME_RULE.test(name)) return phrase("devices.form.nameRule")
  return null
}

// The lines of a list, or undefined for no line. An empty list of the read
// stays, so an entry that the user did not change equals the read.
function listValue(lines: readonly string[], old: unknown): unknown {
  if (lines.length > 0) return lines
  return Array.isArray(old) && old.length === 0 ? old : undefined
}

function linesText(value: unknown): string {
  return strings(value).join("\n")
}

function yesNo(value: unknown): string {
  return typeof value === "boolean" ? (value ? "yes" : "no") : ""
}

function booleanOf(choice: string): boolean | undefined {
  return choice === "yes" ? true : choice === "no" ? false : undefined
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((each) => b.includes(each)) && b.every((each) => a.includes(each))
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string") : []
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
