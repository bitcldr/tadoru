// The rules of the panel "Dynamic updates" on the page of one primary zone: who can change its
// records with an update, a DNS message that adds or removes records, and the two times of aging.
// Each rule shows as the server reads it, with its defaults, so no part of a rule stays out of
// sight. The component calls `t`, so this file gives keys of common.json and no English.
import type { UpdateAgingRow, UpdateAllowRow, ZoneRow } from "../../../lib/api/zones.ts"
import { ruleWords } from "../../../lib/drafts/tables.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { withoutFinalDot } from "../../../lib/record-line.ts"

// One rule of the panel. `who` is the sender: its networks, its keys, or both. `apex` is true where the rule can change the SOA record or the name servers of
// the zone itself. `more` is true where the rule holds a part that the console does not know.
export type UpdateLine = {
  who: readonly Phrase[]
  names: readonly string[]
  everyType: boolean
  types: readonly string[]
  apex: boolean
  udp: Phrase
  more: boolean
}

// What the panel shows. `unread` is a primary zone whose read has no rules, because the server
// could not read its zone.toml. It never reads as a zone with no rule. `aging` is null where the
// zone has none. `more` is true where the read holds a part outside the rules that the console does
// not know, so the panel never says that the zone takes no updates.
export type UpdatesView =
  | { kind: "unread" }
  | {
      kind: "read"
      rules: readonly UpdateLine[]
      aging: AgingView
      more: boolean
    }

// The aging of the view. "unknown" stands for a read with no aging, or with one of a shape that the
// console does not know, so the panel never says that the aging is off.
export type AgingView = { noRefresh: Phrase; refresh: Phrase } | "unknown" | null

// The view of a zone, or null for a zone of another kind, which takes no such rules.
export function updatesView(zone: Pick<ZoneRow, "kind" | "name" | "update">): UpdatesView | null {
  if (zone.kind !== "primary") return null
  const { update } = zone
  if (update === undefined) return { kind: "unread" }
  if (!isObject(update)) return { kind: "read", rules: [], aging: "unknown", more: true }
  // The server gives null for a file with no rule, and a file can hold an empty list too.
  const { allow, aging, ...others } = update
  // Rules of a shape that the console does not know are parts that it does not show.
  const known = allow === null || isRuleList(allow)
  const rules = known ? (allow ?? []).map((rule) => updateLine(rule, zone.name)) : []
  const lines = agingView(aging)
  const more = !known || hasParts(others) || lines === "unknown" || (aging !== null && hasMoreAging(aging))
  return { kind: "read", rules, aging: lines, more }
}

// Whether the console can read each rule of the list: its lists of texts and its switch.
export function isRuleList(allow: unknown): boolean {
  return Array.isArray(allow) && allow.every(isRule)
}

function isRule(rule: unknown): boolean {
  if (!isObject(rule)) return false
  const lists = [rule.from, rule.key, rule.names, rule.types]
  if (!lists.every((list) => list === undefined || isTexts(list))) return false
  return rule.udp === undefined || typeof rule.udp === "boolean"
}

function isTexts(list: unknown): boolean {
  return Array.isArray(list) && list.every((entry) => typeof entry === "string")
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// Whether an object of the read holds a part that the console does not know.
function hasParts(others: object): boolean {
  return Object.keys(others).length > 0
}

// Whether the console can read the two times of the aging.
export function isAging(aging: unknown): boolean {
  if (!isObject(aging)) return false
  return [aging.no_refresh_interval, aging.refresh_interval].every((time) => time === null || typeof time === "string")
}

function hasMoreAging(aging: UpdateAgingRow): boolean {
  return Object.keys(aging).some((key) => key !== "no_refresh_interval" && key !== "refresh_interval")
}

function updateLine(rule: UpdateAllowRow, apexName: string): UpdateLine {
  const { from = [], key = [], names = [], types = [], udp, ...others } = rule
  const keyed = key.length > 0
  const more = hasParts(others)
  return {
    who: whoOf(from, key, more),
    names,
    everyType: types.includes("*"),
    types,
    apex: keyed && coversApex(names, apexName) && (types.includes("*") || types.some(isApexType)),
    udp: udpWords(udp ?? keyed, keyed),
    more,
  }
}

// The words of the sender. A rule with a key and no network takes a signed update from any
// address, and the words say so. The server refuses a rule that names neither, so such a rule lets
// nobody in. But where the rule also holds a part that the console does not know, that part can name
// the sender, so the words say that the console cannot tell.
function whoOf(from: readonly string[], key: readonly string[], more: boolean): readonly Phrase[] {
  if (from.length === 0 && key.length === 0) {
    return [{ key: more ? "zones.updates.whoUnknown" : "zones.updates.whoNobody", values: {} }]
  }
  const words = ruleWords({ from, key })
  return from.length === 0 ? [...words, { key: "zones.updates.anyAddress", values: {} }] : words
}

// The default of `udp` follows the key: a signature proves the sender, and an address over UDP
// proves nothing. So a rule with a key takes UDP unless it says no, and a rule without one takes it
// only where it says yes.
function udpWords(taken: boolean, keyed: boolean): Phrase {
  if (!taken) return { key: "zones.updates.udpNo", values: {} }
  return { key: keyed ? "zones.updates.udpSigned" : "zones.updates.udpForged", values: {} }
}

// Whether a rule names the zone itself. A name of `*.` covers what is under it and not the name, and
// no name of a rule is above the zone, so only the name of the zone covers it.
function coversApex(names: readonly string[], apexName: string): boolean {
  const apex = plainName(apexName)
  return names.some((name) => plainName(name) === apex)
}

// A name as the server compares it: with no final dot, in lower case, and with each escape read, so
// `\104ome.arpa` is `home.arpa`. A dot or a backslash inside a label keeps its backslash, because it
// ends no label.
export function plainName(name: string): string {
  const read = name.replace(/\\(\d{3}|[^])/g, (_, escaped: string) => {
    const char = escaped.length === 3 ? String.fromCharCode(Number(escaped)) : escaped
    return char === "." || char === "\\" ? `\\${char}` : char
  })
  return withoutFinalDot(read).toLowerCase()
}

// The SOA record and the NS records, by their names and by their numbers. The server reads zeros
// before a number too.
const APEX_TYPE = /^(SOA|NS|TYPE0*(6|2))$/i

function isApexType(type: string): boolean {
  return APEX_TYPE.test(type)
}

// The two times as the file writes them, such as "36h". The server takes 7 days for a time that the
// file leaves out, and the read then gives null.
function agingView(aging: UpdateAgingRow | null): AgingView {
  if (aging === null) return null
  if (!isAging(aging)) return "unknown"
  return { noRefresh: interval(aging.no_refresh_interval), refresh: interval(aging.refresh_interval) }
}

function interval(written: string | null): Phrase {
  if (written === null) return { key: "zones.updates.agingDefault", values: {} }
  return { key: "zones.updates.agingWritten", values: { time: written } }
}
