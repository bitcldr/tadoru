// The rules of the Zones pages: the rows of the list, the word of a state, the
// id of a new zone, the lines of the records, and who can change a zone. The
// design is in docs/06-serve/01-zones.md. The component calls `t`, so this
// file gives keys of common.json and no English, except the words of the
// server. The server gives `frozen_since` in seconds since the Unix epoch, and
// `now` is in milliseconds.
import type { Problem } from "../../lib/api/problem.ts"
import type { RecordLine, ZoneRow } from "../../lib/api/zones.ts"
import { DAY_MS, HOUR_MS, MINUTE_MS, SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { recordTypeInfoKey } from "../../lib/query-rows.ts"
import { canWrite, type Role } from "../../lib/session/store.ts"

// The word of a state. A state that the console does not know gets the key
// `zones.stateWord.other`, with the word of the server. A `null` color is
// gray: nothing is wrong, and nothing runs.
export type StateWord = {
  word: Phrase
  color: "pine" | "ochre" | "crimson" | null
}

// One row of the table. `name` has no final dot. `records` is a count, a
// Phrase for "9, 1 off", or null for a dash. `reason` is the words of the
// server for a zone that is not served as usual. `forgottenFreeze` is the
// line under a freeze of more than 24 hours.
export type ZoneListRow = {
  id: string
  name: string
  kind: Phrase
  state: StateWord
  records: number | Phrase | null
  serial: number | null
  reason: string | null
  forgottenFreeze: Phrase | null
  // The kind and the state as the server gave them, for the menu of the row.
  rawKind: ZoneRow["kind"]
  rawState: ZoneRow["state"]
}

// The parts of one record line. The owner is relative to the apex, or whole
// for a new record, and the type carries a class other than IN, such as
// "CH TXT". An empty part is not on the line.
export type RecordParts = { owner: string; ttl: string; type: string; data: string }

// The longest id that the server takes.
const ID_LENGTH = 40

// The name of the zone without its final dot.
export function withoutFinalDot(name: string): string {
  return name.endsWith(".") ? name.slice(0, -1) : name
}

// The rows sorted by name. The server sorts by id, and the user looks for a
// name. `lang` shapes the time of a freeze.
export function zoneRows(zones: readonly ZoneRow[], now: number, lang = "en"): ZoneListRow[] {
  return zones
    .map((zone) => ({
      id: zone.id,
      name: withoutFinalDot(zone.name),
      kind: kindWord(zone.kind),
      state: zoneState(zone, now, lang),
      records: recordsOf(zone),
      serial: zone.serial ?? null,
      reason: zone.reason ?? null,
      forgottenFreeze: forgottenFreeze(zone, now) ? { key: "zones.forgottenFreeze", values: {} } : null,
      rawKind: zone.kind,
      rawState: zone.state,
    }))
    .sort((a, b) => a.name.localeCompare(b.name, "en", { sensitivity: "base" }))
}

export function kindWord(kind: string): Phrase {
  if (kind === "primary" || kind === "stub") return { key: `zones.kindWord.${kind}`, values: {} }
  return { key: "zones.kindWord.other", values: { kind } }
}

// The word of a state that a newer server sends, as it comes, in ochre.
function otherState(state: string): StateWord {
  return { word: { key: "zones.stateWord.other", values: { state } }, color: "ochre" }
}

function recordsOf(zone: ZoneRow): number | Phrase | null {
  if (zone.records === undefined) return null
  if (zone.records_off !== undefined && zone.records_off > 0) {
    return { key: "zones.recordsOff", values: { records: zone.records, off: zone.records_off } }
  }
  return zone.records
}

const SERVING: Readonly<Record<string, StateWord>> = {
  off: { word: { key: "zones.stateWord.off", values: {} }, color: null },
  stopped: { word: { key: "zones.stateWord.stopped", values: {} }, color: "crimson" },
  at_files: { word: { key: "zones.stateWord.atFiles", values: {} }, color: "crimson" },
  unsettled: { word: { key: "zones.stateWord.unsettled", values: {} }, color: "ochre" },
}

// The same states for a zone that is frozen too, with the time of the freeze.
const SERVING_FROZEN: Readonly<Record<string, string>> = {
  off: "zones.alsoFrozen.off",
  stopped: "zones.alsoFrozen.stopped",
  at_files: "zones.alsoFrozen.atFiles",
  unsettled: "zones.alsoFrozen.unsettled",
}

const STATES: Readonly<Record<string, StateWord>> = {
  dynamic: { word: { key: "zones.stateWord.dynamic", values: {} }, color: "pine" },
  static: { word: { key: "zones.stateWord.static", values: {} }, color: "pine" },
}

// The State column, by the first rule that holds: a stub, a zone that is not
// served as usual, a frozen zone, then the state of the server. A word that a
// newer server sends shows as it comes, in `ochre`.
export function zoneState(zone: ZoneRow, now: number, lang = "en"): StateWord {
  if (zone.kind === "stub") return { word: { key: "zones.stateWord.stub", values: {} }, color: null }
  const frozen = zone.state === "frozen" && typeof zone.frozen_since === "number"
  const time = frozen ? frozenFor(zone.frozen_since ?? 0, now, lang) : null
  if (zone.serving !== undefined) {
    const serving = SERVING[zone.serving]
    if (serving === undefined) return otherState(zone.serving)
    const key = SERVING_FROZEN[zone.serving]
    if (time === null || key === undefined) return serving
    return { ...serving, word: { key, values: { time } } }
  }
  if (zone.state === "frozen") {
    if (time === null) return otherState(zone.state)
    return { word: { key: "zones.stateWord.frozen", values: { time } }, color: "ochre" }
  }
  return STATES[zone.state] ?? otherState(zone.state)
}

// True when the zone is frozen for more than 24 hours. A stub never is.
export function forgottenFreeze(zone: ZoneRow, now: number): boolean {
  if (zone.kind === "stub" || zone.state !== "frozen" || typeof zone.frozen_since !== "number") return false
  return now - zone.frozen_since * SECOND_MS > DAY_MS
}

// The span of a freeze in whole days, hours or minutes, such as "2 days".
// Under a minute shows "1 minute".
function frozenFor(sinceSeconds: number, now: number, lang: string): string {
  const span = Math.max(0, now - sinceSeconds * SECOND_MS)
  const [unit, size] =
    span >= DAY_MS
      ? (["day", DAY_MS] as const)
      : span >= HOUR_MS
        ? (["hour", HOUR_MS] as const)
        : (["minute", MINUTE_MS] as const)
  const count = Math.max(1, Math.floor(span / size))
  return new Intl.NumberFormat(lang, { style: "unit", unit, unitDisplay: "long" }).format(count)
}

// The id that fills as the user types the name: lower case, dots as hyphens,
// no other character, no hyphen at either end, at most 40 characters.
export function idFromName(name: string): string {
  const id = name
    .toLowerCase()
    .replaceAll(".", "-")
    .replace(/[^a-z0-9-]/g, "")
  return id.slice(0, ID_LENGTH).replace(/^-+|-+$/g, "")
}

// A name to compare: no spaces around it, no final dot, lower case.
function bare(name: string): string {
  return withoutFinalDot(name.trim()).toLowerCase()
}

// True for the apex and for a name below it, on a label boundary: `mycorp.example`
// is not inside `corp.example`. Final dots and case do not count. An empty name
// or an empty apex gives false.
export function insideZone(name: string, apex: string): boolean {
  const server = bare(name)
  const zone = bare(apex)
  return server !== "" && zone !== "" && (server === zone || server.endsWith(`.${zone}`))
}

// True when the Add dialog asks for the addresses of the name server: it is
// empty, so the default can be inside the zone, or it is inside the zone.
export function needsAddresses(name: string, nameServer: string): boolean {
  return bare(nameServer) === "" || insideZone(nameServer, name)
}

// Letters, digits and hyphens: one label of a host name.
const HOST_LABEL = /^[a-z0-9-]+$/i

// The name inside the zone to suggest for a server written with one label,
// such as `dc1.corp.example` for `dc1`. The server reads `dc1` as the name
// `dc1.` at the root. Every other name gives null: an empty one, the apex itself, and a label that
// is no host name label, such as `@`.
export function oneLabel(name: string, apex: string): string | null {
  const label = name.trim()
  const zone = withoutFinalDot(apex.trim())
  if (!HOST_LABEL.test(label) || zone === "" || label.toLowerCase() === zone.toLowerCase()) return null
  return `${label}.${zone}`
}

// owner, an optional TTL, class, type and data. A class and a type start
// with a letter, so a TTL is never read as a class.
const RECORD_LINE = /^(\S+)\s+(?:(\d+)\s+)?([A-Za-z]\S*)\s+([A-Za-z]\S*)\s+(\S.*?)\s*$/s

// Splits a master file line into its parts. The data is the rest of the line
// after the type, as the server wrote it. A new record of the draft can have
// no TTL. With no apex, the name stays whole, so a new record shows the name
// that the server gets. A line that does not read gives the whole line as
// data.
export function splitRecord(line: string, apex: string | null): RecordParts {
  const match = RECORD_LINE.exec(line)
  if (match === null) return { owner: "", ttl: "", type: "", data: line }
  const [, owner = "", ttl = "", recordClass = "", type = "", data = ""] = match
  return {
    owner: apex === null ? owner : relativeOwner(owner, apex),
    ttl,
    type: recordClass.toUpperCase() === "IN" ? type : `${recordClass} ${type}`,
    data,
  }
}

// The label of each part of a record line, in the order of the line, as
// LabeledRecord draws them. A part that the line does not have is left out.
export type LabeledPart = { key: "zones.owner" | "zones.ttl" | "zones.type" | "zones.data"; value: string }

export function labeledParts(parts: RecordParts): LabeledPart[] {
  const all: LabeledPart[] = [
    { key: "zones.owner", value: parts.owner },
    { key: "zones.ttl", value: parts.ttl },
    { key: "zones.type", value: parts.type },
    { key: "zones.data", value: parts.data },
  ]
  return all.filter((part) => part.value !== "")
}

// The key of the plain description of the type of a record line, or null for
// a type with none. A class other than IN comes before the type, as in
// "CH TXT" (splitRecord), so the type is the last word.
export function lineTypeInfoKey(type: string): string | null {
  return recordTypeInfoKey(type.split(" ").at(-1) ?? "")
}

// "@" for the apex, "ns" for ns.home.arpa. in home.arpa. A name outside the
// zone stays absolute.
export function relativeOwner(owner: string, apex: string): string {
  const bare = withoutFinalDot(owner)
  const name = bare.toLowerCase()
  const zone = withoutFinalDot(apex).toLowerCase()
  if (name === zone) return "@"
  if (name.endsWith(`.${zone}`)) return bare.slice(0, bare.length - zone.length - 1)
  return owner
}

// "Remove zone", "Turn off" and "Turn on" are for an `operator` or an `admin`
// on a primary zone that is not frozen, because the routes refuse a stub and a
// frozen zone. Freeze and thaw have their own rule: the page offers one of the
// two to a primary zone.
export function canChangeZone(row: Pick<ZoneRow, "kind" | "state">, role: Role): boolean {
  return canWrite(role) && row.kind === "primary" && row.state !== "frozen"
}

// The records of a zone change through the draft for an `operator` or an
// `admin`, on a primary zone that is on and not frozen. The route refuses a
// stub, a frozen zone and a zone that is off.
export function canChangeRecords(zone: Pick<ZoneRow, "kind" | "state" | "enabled">, role: Role | null): boolean {
  return role !== null && canChangeZone(zone, role) && zone.enabled
}

// True where the page says to turn the zone on to change its records: a
// zone that is off and could change them once on. The page shows no edit
// control there (ADR-007).
export function turnOnToEdit(zone: Pick<ZoneRow, "kind" | "state" | "enabled">, role: Role | null): boolean {
  return role !== null && canChangeZone(zone, role) && !zone.enabled
}

// Why the page holds changes of records that it cannot save now, or null:
// the zone is not a primary zone, the role lost the right, the zone froze, or
// it went off. The draft and its
// bar stay, so leaving the page still asks first.
export type DraftWait = "kind" | "role" | "frozen" | "off"

export function draftWaits(
  zone: Pick<ZoneRow, "kind" | "state" | "enabled">,
  role: Role | null,
  count: number,
): DraftWait | null {
  if (count === 0 || canChangeRecords(zone, role)) return null
  // A zone of another kind takes no change of records, whoever asks.
  if (zone.kind !== "primary") return "kind"
  if (role === null || !canWrite(role)) return "role"
  return zone.state === "frozen" ? "frozen" : "off"
}

// One item of the menu of a record, in the order it shows.
export type RecordMenuItem = "edit" | "turnOff" | "turnOn" | "remove"

// The types that a change of records refuses: the SOA moves by the scheme of
// the zone, an ANAME changes through an edit of the zone file, and a signer
// makes the rest.
const FIXED_TYPES = new Set(["SOA", "ANAME", "RRSIG", "NSEC", "DNSKEY", "NSEC3", "NSEC3PARAM"])

// What the menu of a record offers: "Edit", "Turn off" or "Turn on", and
// "Remove". A record of a type that the route refuses gets no menu.
export function recordMenu(line: RecordLine, apex: string): RecordMenuItem[] {
  const { type } = splitRecord(line.record, apex)
  if (type === "" || FIXED_TYPES.has(type.toUpperCase())) return []
  // An edit of a record that is off would turn it on, so it has no "Edit".
  return line.off ? ["turnOn", "remove"] : ["edit", "turnOff", "remove"]
}

// What the menu of a row offers: "Remove zone" where canChangeZone holds, the
// line "Thaw the zone first." for a frozen primary zone, and no menu for a stub
// and for a viewer.
export type RowMenu = "remove" | "thawFirst" | "none"

export function rowMenu(row: Pick<ZoneRow, "kind" | "state">, role: Role | null): RowMenu {
  if (role === null || !canWrite(role) || row.kind !== "primary") return "none"
  return canChangeZone(row, role) ? "remove" : "thawFirst"
}

// One item of the menu of the page of a zone, in the order it shows.
export type ZoneMenuItem =
  "turnOff" | "turnOn" | "freeze" | "replace" | "updatesOnServer" | "thaw" | "remove" | "thawFirst"

// What the menu of the page offers. A stub and a viewer get none. A zone that
// is not frozen gets "Turn off" or "Turn on", "Freeze", "Replace records from
// a file", and "Remove zone". A zone that takes dynamic updates gets the line
// "Takes updates: replace its records on the server." in place of the replace,
// because the server refuses an import into it. A frozen zone gets "Thaw", and
// the line "Thaw the zone first." in place of the turn and the removal, which
// the server refuses for a frozen zone.
export function zoneMenu(zone: Pick<ZoneRow, "kind" | "state" | "enabled">, role: Role | null): ZoneMenuItem[] {
  if (role === null || !canWrite(role) || zone.kind !== "primary") return []
  if (!canChangeZone(zone, role)) return ["thaw", "thawFirst"]
  const replace = zone.state === "dynamic" ? "updatesOnServer" : "replace"
  return [zone.enabled ? "turnOff" : "turnOn", "freeze", replace, "remove"]
}

// The link target of the page of one zone, /zones/<id>/. The id of a zone
// holds no ".", so it can be in the path (ADR-047).
export function zoneHref(id: string) {
  return { to: "/zones/$id/", params: { id } } as const
}

// True when the read of a zone says that no zone has this id: a 404, or a 400
// for an id that the server cannot read. A new read cannot help.
export function zoneGone(problem: Problem): boolean {
  return problem.status === 404 || problem.status === 400
}
