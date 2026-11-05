// The rules of the devices page: the two lists of clients.toml in the draft,
// the rows of the devices table and of the groups table, whether the draft
// names any device, and the facts of the questions before a removal. The
// design is in docs/03-filter/03-devices.md (ADR-062). The component calls
// `t`, so this file gives keys of common.json and no English.
import { addressForm } from "../../lib/address-form.ts"
import type { DevicePolicy } from "../../lib/api/devices.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { BlockingSettings } from "../../lib/api/settings.ts"
import { textOf } from "../../lib/blocking/names.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import { draftOf, type ListSpec, type ListsState, type Mark, type Row, rowsOf } from "../../lib/drafts/lists-draft.ts"
import { takesDone } from "../../lib/form-close.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { DEFAULT_GROUP } from "./entries.ts"

type Group = DevicePolicy["groups"][number]

const nameOf = (entry: Entry) => textOf(entry.name)

// The two lists of clients.toml. The order of each changes no answer, so the
// console never reorders them (ADR-041). The name of a group never changes
// (decision 156), so "Keep your list" can match a group by its name.
export const DEVICE_LISTS: readonly ListSpec[] = [
  { name: "client", nameOf, moves: false },
  { name: "group", nameOf, moves: false, id: "name" },
]

// An address of a device as the file writes it, and the address of the read
// that its link to the query log names, or null for no link.
export type Selector = { value: string; link: string | null }

// A device of the draft, or the row of every other device. `arrivedOn`
// holds the listening addresses of this server. `refused` is the refusal of
// the server that names the device, or null.
export type DeviceRow =
  | {
      kind: "named"
      key: string
      mark: Mark | null
      refused: Problem | null
      name: string
      group: string
      addresses: Selector[]
      subnets: string[]
      arrivedOn: string[]
    }
  | { kind: "every-other"; group: string }

// The lists of a group. `label` is "All lists" or "No lists", or null when
// the ids say it all. `ids` shows in small text under "All lists".
export type ListsCell = { label: Phrase | null; ids: string[] }

// The answer to a blocked name, and the addresses of the `address` mode.
export type AnswerCell = { mode: Phrase; addresses: string[] }

// `key` is the key of the entry in the draft, or null for the built-in group
// `default`, which the file does not hold. A refusal that names the group by
// its place or by its name, such as group.kids.sources, marks its row
// (ADR-062.8).
export type GroupRow = {
  name: string
  key: string | null
  mark: Mark | null
  // The refusal of the server that names the group, or null.
  refused: Problem | null
  devices: number
  blocking: Phrase & { color: "ochre" | null }
  lists: ListsCell
  rules: Phrase
  answer: AnswerCell
  also: Phrase[]
}

// The devices of the draft in the order of the file, each removed device at
// its place. The row of every other device comes last, with the group
// `default`, because it is not one device. An address links to its queries
// only where the read holds it for the device, and the row is not new or
// changed, because the server does not use the draft before the save. A
// refusal that names the device by its place in the sent list marks its row
// (ADR-040.6).
export function deviceRows(state: ListsState, policy: DevicePolicy): DeviceRow[] {
  const rows: DeviceRow[] = rowsOf(state, "client").map((row) => {
    const name = textOf(row.entry.name)
    const read = row.mark === "new" || row.mark === "changed" ? undefined : policy.clients.find((c) => c.name === name)
    return {
      kind: "named",
      key: row.key,
      mark: row.mark,
      refused: state.refusal !== null && state.refusal.key === row.key ? state.refusal.problem : null,
      name,
      group: groupOf(row.entry),
      addresses: strings(row.entry.addresses).map((value) => ({ value, link: linkOf(value, read?.addresses ?? []) })),
      subnets: strings(row.entry.subnets),
      arrivedOn: strings(row.entry.arrived_on),
    }
  })
  rows.push({ kind: "every-other", group: DEFAULT_GROUP })
  return rows
}

// The address of the read that names the same address, so an IPv6 address
// that the file writes in another form, such as in capitals or with zeros,
// still links.
function linkOf(value: string, read: readonly string[]): string | null {
  const wanted = addressForm(value)
  return read.find((address) => addressForm(address) === wanted) ?? null
}

// One row for each group: `default` first, then the groups of the draft in
// the order of the file, each removed group at its place. Where the file
// holds no group `default`, its row takes the built-in policy of the read.
// The count of devices is that of the draft, and every other device counts
// as one device of `default`.
export function groupRows(state: ListsState, policy: DevicePolicy): GroupRow[] {
  const counts = new Map<string, number>([[DEFAULT_GROUP, 1]])
  for (const item of draftOf(state, "client").list) {
    const name = groupOf(item.entry)
    counts.set(name, (counts.get(name) ?? 0) + 1)
  }
  const devices = (name: string) => counts.get(name) ?? 0
  const read = new Map(policy.groups.map((group) => [group.name, group]))
  const rows = rowsOf(state, "group")
  const own = rows.find((row) => textOf(row.entry.name) === DEFAULT_GROUP)
  const builtIn = read.get(DEFAULT_GROUP)
  const entry = (row: Row) => entryRow(row, read, devices, state.refusal)
  const first = own ? [entry(own)] : builtIn ? [readRow(builtIn, devices)] : []
  return [...first, ...rows.filter((row) => row !== own).map(entry)]
}

// The row of the built-in group, from the read.
function readRow(group: Group, devices: (name: string) => number): GroupRow {
  let lists: ListsCell
  if (group.sources === "all") lists = { label: phrase("devices.allLists"), ids: group.resolved_sources }
  else if (group.resolved_sources.length === 0) lists = { label: phrase("devices.noLists"), ids: [] }
  else lists = { label: null, ids: group.resolved_sources }
  return {
    name: group.name,
    key: null,
    mark: null,
    refused: null,
    devices: devices(group.name),
    blocking: blockingOf(group.blocking),
    lists,
    rules: rulesOf(group.blocks, group.allows),
    answer: answerOf(group),
    also: alsoOf(group),
  }
}

// The row of a group of the draft. "All lists" follows a list that the
// server adds later, so it keeps its word, with the ids that the read
// resolves where the read holds the group on all lists too. A word of
// `sources` that the console does not know shows as it is.
function entryRow(
  row: Row,
  read: ReadonlyMap<string, Group>,
  devices: (name: string) => number,
  refusal: ListsState["refusal"],
): GroupRow {
  const { entry } = row
  const name = textOf(entry.name)
  const sources = entry.sources
  const resolved = read.get(name)
  let lists: ListsCell
  if (Array.isArray(sources)) {
    const ids = strings(sources)
    lists = ids.length === 0 ? { label: phrase("devices.noLists"), ids } : { label: null, ids }
  } else if (sources === "all") {
    lists = { label: phrase("devices.allLists"), ids: resolved?.sources === "all" ? resolved.resolved_sources : [] }
  } else {
    lists = { label: null, ids: [textOf(sources)].filter((id) => id !== "") }
  }
  return {
    name,
    key: row.key,
    mark: row.mark,
    refused: refusal !== null && refusal.key === row.key ? refusal.problem : null,
    devices: devices(name),
    blocking: blockingOf(entry.blocking !== false),
    lists,
    rules: rulesOf(strings(entry.block).length, strings(entry.allow).length),
    answer: answerOf(entry),
    also: alsoOf(entry),
  }
}

function blockingOf(on: boolean): GroupRow["blocking"] {
  return on ? { ...phrase("devices.blockingOn"), color: null } : { ...phrase("devices.blockingOff"), color: "ochre" }
}

function rulesOf(blocks: number, allows: number): Phrase {
  if (blocks === 0 && allows === 0) return phrase("devices.noRules")
  return { key: "devices.ownRules", values: { blocks, allows } }
}

// The parts of the answer of a group, as the read or the file gives them.
type Parts = Readonly<{
  mode?: unknown
  block_v4?: unknown
  block_v6?: unknown
  cname_blocking?: unknown
  canary?: unknown
  private_relay?: unknown
}>

const MODES = new Set(["zero", "nodata", "nxdomain", "address"])

// With no mode, blocking.toml decides the answer, so the page says
// "Default". A mode that a newer server sends shows as it comes.
function answerOf(group: Parts): AnswerCell {
  const mode = textOf(group.mode)
  if (mode === "") return { mode: phrase("devices.mode.default"), addresses: [] }
  if (!MODES.has(mode)) return { mode: { key: "devices.mode.other", values: { mode } }, addresses: [] }
  const addresses = mode === "address" ? [textOf(group.block_v4), textOf(group.block_v6)].filter((a) => a !== "") : []
  return { mode: phrase(`devices.mode.${mode}`), addresses }
}

const RELAY_KEYS: Readonly<Record<string, string>> = {
  block: "devices.part.relayBlock",
  allow: "devices.part.relayAllow",
}

// The extra parts that the group sets. An absent part is left out, because
// blocking.toml decides it.
function alsoOf(group: Parts): Phrase[] {
  const parts: Phrase[] = []
  if (typeof group.cname_blocking === "boolean") {
    parts.push(phrase(group.cname_blocking ? "devices.part.cnameOn" : "devices.part.cnameOff"))
  }
  if (typeof group.canary === "boolean") {
    parts.push(phrase(group.canary ? "devices.part.canaryOn" : "devices.part.canaryOff"))
  }
  const relay = textOf(group.private_relay)
  if (relay !== "") {
    const key = RELAY_KEYS[relay]
    parts.push(key ? phrase(key) : { key: "devices.part.relayOther", values: { value: relay } })
  }
  return parts
}

// True when the draft names no device, also no removed one, so the page
// shows its empty state above the groups table.
export function isUnnamed(state: ListsState): boolean {
  return rowsOf(state, "client").length === 0
}

// What "Remove" of a group does (decision 155). A group that devices of the
// draft are in cannot go: the dialog names those devices, and the draft
// stays as it is, because the server refuses a device whose group is gone.
// Else the page asks first. Null for a key that the draft does not hold.
export type GroupRemoval = { kind: "in-use"; name: string; devices: string[] } | { kind: "free"; name: string }

export function groupRemoval(state: ListsState, key: string): GroupRemoval | null {
  const item = draftOf(state, "group").list.find((each) => each.key === key)
  if (item === undefined) return null
  const name = textOf(item.entry.name)
  const devices = devicesOf(state, name)
  return devices.length > 0 ? { kind: "in-use", name, devices } : { kind: "free", name }
}

// True where the confirm of a question removes its entry: a device, the
// group default of the file ("Use the built-in policy"), or a group that no
// device of the draft is in. The page asks it at the click on "Remove" in
// the question too, because a device can join the group while the question
// shows (decision 155).
export function removes(
  state: ListsState,
  removing: { list: "client" | "group"; key: string; builtIn?: true },
): boolean {
  if (removing.list === "group" && removing.builtIn !== true) return groupRemoval(state, removing.key)?.kind === "free"
  return draftOf(state, removing.list).list.some((item) => item.key === removing.key)
}

// The id of the row of a group, for its menu and its "Undo". The group
// default has one id, whether it comes from the read or from the file, so
// the focus finds its row after the form of the built-in policy adds it.
export function groupRowId(row: Pick<GroupRow, "name" | "key">): string {
  return row.key === null || row.name === DEFAULT_GROUP ? BUILT_IN : row.key
}

// The id of the row whose menu takes the focus after the review closes on
// a refusal that names the entry of the key. A group takes the id of its
// row (groupRowId), so the refusal of the group default finds its menu.
export function refusedRowId(state: ListsState, key: string): string {
  const group = draftOf(state, "group").list.find((item) => item.key === key)
  return group === undefined ? key : groupRowId({ key, name: nameOf(group.entry) })
}

// The key of the form of the built-in group `default`, which the file does
// not hold, and the entry that the form opens with: the values of the
// built-in policy, every list and no part of its own.
export const BUILT_IN = "built-in"
export const BUILT_IN_ENTRY: Entry = { name: DEFAULT_GROUP, sources: "all" }

// What "Done" of a form does: add an entry to its list, change the entry of
// its key, or nothing. The form of the built-in `default` adds an entry
// `default` only where its inputs changed. `open` is the open form, or null
// while no form is open, also while a drawer slides out, and "Done" of a
// form that is not the open one gives null.
export type FormStep = { kind: "add" } | { kind: "edit"; key: string } | { kind: "none" }

export function formStep(open: { list: string; key: string } | null, list: string, edited: boolean): FormStep | null {
  if (open === null || !takesDone(open.list === list)) return null
  if (open.key === "new") return { kind: "add" }
  if (open.key === BUILT_IN) return edited ? { kind: "add" } : { kind: "none" }
  return { kind: "edit", key: open.key }
}

// The names of the devices of the draft in the group, for the dialog of its
// removal (decision 155). A removed device is not in the group.
export function devicesOf(state: ListsState, group: string): string[] {
  return draftOf(state, "client")
    .list.filter((item) => groupOf(item.entry) === group)
    .map((item) => textOf(item.entry.name))
}

// The patterns of blocking.toml that name the group, for the question of its
// removal. The server refuses the save until no pattern names it. No read
// gives no pattern.
export function patternsNaming(blocking: BlockingSettings | null, group: string): string[] {
  return (blocking?.regex ?? []).filter((regex) => regex.groups?.includes(group) === true).map((regex) => regex.pattern)
}

// What the question before the removal of a group shows about the patterns
// that name it. Each question reads blocking.toml again. While the read
// runs, it shows one gray line and no pattern. A failed read gives no
// pattern, also where an older read gave some.
export type QuestionPatterns = { loading: boolean; patterns: readonly string[] }

export function questionPatterns(
  read: { blocking: BlockingSettings | null; fetching: boolean; failed: boolean },
  group: string,
): QuestionPatterns {
  if (read.fetching) return { loading: true, patterns: [] }
  return { loading: false, patterns: read.failed ? [] : patternsNaming(read.blocking, group) }
}

// The names that a new or edited entry of the list cannot take: the names of
// the other entries of the draft. A removed entry goes with the save, so its
// name is free, as for a rename by a removal and an add.
export function takenNames(state: ListsState, list: "client" | "group", key: string | null): string[] {
  return draftOf(state, list)
    .list.filter((item) => item.key !== key)
    .map((item) => textOf(item.entry.name))
}

// True where "Undo" of a removed entry can put it back: no other entry of
// its list in the draft holds its name, because the server refuses two
// entries of one name. A device also needs its group: default, or a group
// of the draft, so a device never comes back into a group that the draft
// removed (decision 155). The page shows "Undo" only then.
export function undoAllowed(state: ListsState, list: "client" | "group", key: string): boolean {
  const row = rowsOf(state, list).find((each) => each.key === key)
  if (row?.mark !== "removed") return false
  if (takenNames(state, list, key).includes(textOf(row.entry.name))) return false
  const group = groupOf(row.entry)
  return list === "group" || group === DEFAULT_GROUP || takenNames(state, "group", null).includes(group)
}

// One choice of the select "Group" of the form of a device. `inFile` is
// false for a group that the draft does not hold.
export type GroupChoice = { name: string; inFile: boolean }

// The choices of the select "Group": `default` first, then the groups of the
// draft in the order of the file. A removed group is not one. The group that
// the device names stays where the draft lacks it, and the server names the
// refusal.
export function groupChoices(state: ListsState, current: string): GroupChoice[] {
  const names = draftOf(state, "group")
    .list.map((item) => textOf(item.entry.name))
    .filter((name) => name !== DEFAULT_GROUP)
  const choices = [DEFAULT_GROUP, ...names].map((name) => ({ name, inFile: true }))
  if (!choices.some((choice) => choice.name === current)) choices.push({ name: current, inFile: false })
  return choices
}

// True where the refusal is about blocking.toml, such as a pattern that
// names a group that the save removes. The page then links to the Rules
// page.
export function aboutRules(problem: Pick<Problem, "file">): boolean {
  return problem.file?.split("/").pop() === "blocking.toml"
}

// The group of a device: the one that it names, or `default`.
function groupOf(entry: Entry): string {
  return textOf(entry.group) || DEFAULT_GROUP
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item) => typeof item === "string") : []
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
