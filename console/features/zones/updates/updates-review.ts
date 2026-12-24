// The review of a change of who can update a zone. It draws the body of the save itself, through the
// view of the panel, so it shows what goes to the server and not what the fields hold. It shows every
// rule of the new list, so the user sees who can change the zone after the save. The component calls
// `t`, so this file gives keys of common.json and no English.
import type { UpdateAllowRow, UpdateRow } from "../../../lib/api/zones.ts"
import { sameValue } from "../../../lib/drafts/values.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import type { UpdatesBody, UpdatesInputs } from "./updates-edit.ts"
import { type AgingView, plainName, type UpdateLine, updatesView } from "./updates.ts"

export type BlockWord = "new" | "changed" | "same" | "removed"

// One rule of the review. `was` is its number in the read, and null for a new one. `number` is its
// number in the list that goes out, and null for a removed one. `old` is null for a rule that is new
// or the same. `warns` names each thing that the save lets the rule do and that it did not do before.
// `added` holds each value of a changed rule that the old rule did not have, one entry for each.
export type UpdatesBlock = {
  id: string
  word: BlockWord
  was: number | null
  number: number | null
  old: UpdateLine | null
  new: UpdateLine | null
  warns: readonly Phrase[]
  added: readonly AddedValue[]
}

// `label` is a key of common.json that says what the value is. A label with no value says it alone.
export type AddedValue = { label: string; value: string | null }

export type UpdatesReview = {
  blocks: readonly UpdatesBlock[]
  // The old and the new aging, or null where the body does not change it.
  aging: { old: AgingView; new: AgingView } | null
  // The lines above the blocks.
  notes: readonly Phrase[]
}

type Zone = { name: string; update: UpdateRow }

export function updatesReview(zone: Zone, inputs: UpdatesInputs, body: UpdatesBody): UpdatesReview {
  const next = afterBody(zone.update, body)
  const before = viewOf(zone.name, zone.update)
  const after = viewOf(zone.name, next)
  const oldRules = zone.update.allow ?? []
  const newRules = next.allow ?? []
  const blocks = placesOf(oldRules.length, inputs).map(({ id, was, at }): UpdatesBlock => {
    const oldLine = was === null ? undefined : before.rules[was]
    const newLine = at === null ? undefined : after.rules[at]
    const oldRule = was === null ? undefined : oldRules[was]
    const newRule = at === null ? undefined : newRules[at]
    const same = sameValue(oldRule, newRule)
    return {
      id,
      word: oldRule === undefined ? "new" : newRule === undefined ? "removed" : same ? "same" : "changed",
      was: was === null ? null : was + 1,
      number: at === null ? null : at + 1,
      old: same ? null : (oldLine ?? null),
      new: newLine ?? null,
      warns: warnsOf(oldLine, oldRule, newLine, newRule),
      added: oldRule === undefined || newRule === undefined ? [] : addedTo(oldRule, newRule),
    }
  })
  return {
    blocks,
    aging: sameValue(zone.update.aging, next.aging) ? null : { old: before.aging, new: after.aging },
    notes: notesOf(oldRules.length, body),
  }
}

type Place = { id: string; was: number | null; at: number | null }

// Each rule of the read in its order, then the new ones. The form keeps the order of the read.
function placesOf(count: number, { rules }: UpdatesInputs): Place[] {
  const places = rules.map(({ id, at: was }, at): Place => ({ id, was, at }))
  const read = Array.from(
    { length: count },
    (_, was): Place => places.find((place) => place.was === was) ?? { id: `removed-${was}`, was, at: null },
  )
  return [...read, ...places.filter((place) => place.was === null)]
}

function viewOf(name: string, update: UpdateRow): { rules: readonly UpdateLine[]; aging: AgingView } {
  const view = updatesView({ kind: "primary", name, update })
  return view?.kind === "read" ? view : { rules: [], aging: null }
}

// The rules and the aging as a read gives them once the server took the body.
export function afterBody(update: UpdateRow, body: UpdatesBody): UpdateRow {
  const allow = body["update.allow"] ?? update.allow
  if (body["update.aging"] === null) return { allow, aging: null }
  const { "update.aging.no_refresh_interval": noRefresh, "update.aging.refresh_interval": refresh } = body
  if (noRefresh === undefined && refresh === undefined) return { allow, aging: update.aging }
  const old = update.aging ?? { no_refresh_interval: null, refresh_interval: null }
  return {
    allow,
    aging: {
      no_refresh_interval: noRefresh === undefined ? old.no_refresh_interval : noRefresh,
      refresh_interval: refresh === undefined ? old.refresh_interval : refresh,
    },
  }
}

function notesOf(oldCount: number, body: UpdatesBody): Phrase[] {
  const allow = body["update.allow"]
  if (allow === undefined) return []
  const keys: string[] = []
  // Where the server writes the rules again, it keeps no comment inside one.
  if (oldCount > 0) keys.push("comments")
  if (oldCount === 0) keys.push("firstRule")
  if (allow.length === 0) keys.push(body["update.aging"] === null ? "closedWithAging" : "closed")
  return keys.map((key) => ({ key: `zones.updates.note.${key}`, values: {} }))
}

// What a rule lets a sender do that a reader has to see before the save.
type Holds = (line: UpdateLine, rule: UpdateAllowRow) => boolean
const keyed = ({ key = [] }: UpdateAllowRow) => key.length > 0
const placed = ({ from = [] }: UpdateAllowRow) => from.length > 0

const WARNS: readonly (readonly [string, Holds])[] = [
  ["anyAddress", (_, rule) => keyed(rule) && !placed(rule)],
  ["unsigned", (_, rule) => placed(rule) && !keyed(rule)],
  ["forged", (line) => line.udp.key === "zones.updates.udpForged"],
  ["everyType", (line) => line.everyType],
  ["apex", (line) => line.apex],
]

function warnsOf(
  oldLine: UpdateLine | undefined,
  oldRule: UpdateAllowRow | undefined,
  line: UpdateLine | undefined,
  rule: UpdateAllowRow | undefined,
): Phrase[] {
  if (line === undefined || rule === undefined) return []
  return WARNS.filter(([, holds]) => {
    const before = oldLine !== undefined && oldRule !== undefined && holds(oldLine, oldRule)
    return holds(line, rule) && !before
  }).map(([name]) => ({ key: `zones.updates.warn.${name}`, values: {} }))
}

const lower = (text: string) => text.toLowerCase()

// Each value of the new rule that the old one did not have, also where another value of the old rule
// covers it: the reader compares the ranges, and this file does not. The compare goes as the server
// reads a name and a type, so another way to write a value is no new one.
function addedTo(old: UpdateAllowRow, next: UpdateAllowRow): AddedValue[] {
  const more = (label: string, before: readonly string[] = [], after: readonly string[] = [], plain = lower) => {
    const had = new Set(before.map(plain))
    return after.filter((value) => !had.has(plain(value))).map((value) => ({ label, value }))
  }
  const takesUdp = (rule: UpdateAllowRow) => rule.udp ?? keyed(rule)
  const values: AddedValue[] = [
    ...more("network", old.from, next.from),
    ...more("key", old.key, next.key, plainName),
    ...more("name", old.names, next.names, plainName),
    ...more("type", old.types, next.types).map((type) =>
      type.value === "*" ? { label: "everyType", value: null } : type,
    ),
    ...(takesUdp(next) && !takesUdp(old) ? [{ label: "udp", value: null }] : []),
  ]
  return values.map(({ label, value }) => ({ label: `zones.updates.added.${label}`, value }))
}
