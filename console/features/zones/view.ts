// The rules of the Zones pages: the rows of the list, the word of a state, the
// id of a new zone, the lines of the records, and who can change a zone. The
// component calls `t`, so this file gives keys of common.json and no English,
// except the words of the server. The server gives `frozen_since` in seconds
// since the Unix epoch, and `now` is in milliseconds.
import type { Problem } from "../../lib/api/problem.ts"
import type { RecordLine, ZoneRow } from "../../lib/api/zones.ts"
import { DAY_MS, HOUR_MS, MINUTE_MS, SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { splitRecord, withoutFinalDot, zoneName } from "../../lib/record-line.ts"
import { canChangeRecords, takesChange, type ZoneRights } from "../../lib/zone-rights.ts"
import { copiesZone } from "./refresh.ts"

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
  // True where the zone serves signed answers now. The primary of a secondary zone can be the one that
  // signs. An older server says nothing, which is false.
  signed: boolean
  // The kind and the state as the server gave them, for the menu of the row.
  rawKind: ZoneRow["kind"]
  rawState: ZoneRow["state"]
  // The id of the secondary catalog that made the zone, where one did.
  madeBy: string | undefined
}

// The longest id that the server takes.
const ID_LENGTH = 40

// The rows sorted by name. The server sorts by id, and the user looks for a
// name. `lang` shapes the time of a freeze.
export function zoneRows(zones: readonly ZoneRow[], now: number, lang = "en"): ZoneListRow[] {
  return zones
    .map((zone) => ({
      id: zone.id,
      name: zoneName(zone.name),
      kind: kindWord(zone.kind),
      state: zoneState(zone, now, lang),
      records: recordsOf(zone),
      serial: zone.serial ?? null,
      reason: zone.reason ?? null,
      forgottenFreeze: forgottenFreeze(zone, now) ? { key: "zones.forgottenFreeze", values: {} } : null,
      signed: zone.signed === true,
      rawKind: zone.kind,
      rawState: zone.state,
      madeBy: zone.made_by,
    }))
    .sort((a, b) => a.name.localeCompare(b.name, "en", { sensitivity: "base" }))
}

export function kindWord(kind: string): Phrase {
  if (kind === "primary" || kind === "stub" || kind === "catalog") return { key: `zones.kindWord.${kind}`, values: {} }
  if (kind === "secondary") return { key: "zones.kindWord.secondary", values: {} }
  if (kind === "secondary_catalog") return { key: "zones.kindWord.secondaryCatalog", values: {} }
  if (kind === "local_root") return { key: "zones.kindWord.localRoot", values: {} }
  return { key: "zones.kindWord.other", values: { kind } }
}

// The word of a state that a newer server sends, as it comes, in ochre.
function otherState(state: string): StateWord {
  return { word: { key: "zones.stateWord.other", values: { state } }, color: "ochre" }
}

// The count of records of a zone, such as 14, or "14, 1 off", or null where
// the server gives none. The list and the review of an import show it.
export function recordsOf(zone: Pick<ZoneRow, "records" | "records_off">): number | Phrase | null {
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
  unloaded: { word: { key: "zones.stateWord.unloaded", values: {} }, color: "ochre" },
  expired: { word: { key: "zones.stateWord.expired", values: {} }, color: "crimson" },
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

// The word of a local root that is on: whether the walk of the resolver reads
// its copy now, and why not. A choice of the configuration, a resolver that
// forwards or does not check by DNSSEC, is gray. A copy that the walk cannot
// read, or a moment after a change, is `ochre`, because the walk then asks the
// root servers. A reason that a newer server sends shows as it comes.
const LOCAL_ROOT_REASONS: Readonly<Record<string, StateWord>> = {
  off: { word: { key: "zones.stateWord.off", values: {} }, color: null },
  forwarding: { word: { key: "zones.localRoot.forwarding", values: {} }, color: null },
  "not-validating": { word: { key: "zones.localRoot.notValidating", values: {} }, color: null },
  pending: { word: { key: "zones.localRoot.pending", values: {} }, color: "ochre" },
  unloaded: { word: { key: "zones.localRoot.unloaded", values: {} }, color: "ochre" },
  expired: { word: { key: "zones.localRoot.expired", values: {} }, color: "ochre" },
  withdrawn: { word: { key: "zones.localRoot.withdrawn", values: {} }, color: "ochre" },
  "no-anchor": { word: { key: "zones.localRoot.noAnchor", values: {} }, color: "ochre" },
  clock: { word: { key: "zones.localRoot.clock", values: {} }, color: "ochre" },
}

function localRootState(local: ZoneRow["local_root"]): StateWord {
  if (local?.in_use === true) return { word: { key: "zones.localRoot.inUse", values: {} }, color: "pine" }
  const reason = local?.reason
  if (reason === undefined) return { word: { key: "zones.localRoot.notInUse", values: {} }, color: "ochre" }
  return LOCAL_ROOT_REASONS[reason] ?? otherState(reason)
}

// The State column, by the first rule that holds: a stub, a zone that is not
// served as usual, a local root, a catalog zone, a copy of a secondary zone, a frozen zone, then the
// state of the server. A catalog zone is never frozen, and the server builds
// its records, so its `state` does not show. A local root answers no client,
// so its `state` does not show either. A word that a newer server sends shows
// as it comes, in `ochre`.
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
  if (zone.kind === "local_root") return localRootState(zone.local_root)
  if (zone.kind === "catalog") return { word: { key: "zones.stateWord.catalog", values: {} }, color: null }
  // The records of a secondary zone are a copy, so "Serves its files" does not fit it.
  if ((zone.kind === "secondary" || zone.kind === "secondary_catalog") && zone.state === "static") {
    return { word: { key: "zones.stateWord.copy", values: {} }, color: "pine" }
  }
  if (zone.state === "frozen") {
    if (time === null) return otherState(zone.state)
    return { word: { key: "zones.stateWord.frozen", values: { time } }, color: "ochre" }
  }
  return STATES[zone.state] ?? otherState(zone.state)
}

// True where the page of the zone reads and shows its records, and offers
// "Download". A stub holds no records. The records of a local root are a copy
// of the root zone, and no route reads them.
export function readsRecords(kind: ZoneRow["kind"]): boolean {
  return kind !== "stub" && kind !== "local_root"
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

// True where the page says to turn the zone on to change its records: a
// zone that is off and could change them once on, by the rule of
// canChangeRecords. The account can also turn it on, which is a change of the
// settings. A catalog zone that is off never could. The page shows no
// edit control there.
export function turnOnToEdit(zone: Pick<ZoneRow, "kind" | "state" | "enabled">, rights: ZoneRights): boolean {
  return rights.settings && canChangeRecords({ ...zone, enabled: true }, rights) && !zone.enabled
}

// Why the page holds changes of records that it cannot save now, or null:
// the zone is not a primary zone, the account lost the right, the zone froze, or
// it went off. The draft and its
// bar stay, so leaving the page still asks first.
export type DraftWait = "kind" | "role" | "frozen" | "off"

export function draftWaits(
  zone: Pick<ZoneRow, "kind" | "state" | "enabled">,
  rights: Pick<ZoneRights, "write">,
  count: number,
): DraftWait | null {
  if (count === 0 || canChangeRecords(zone, rights)) return null
  // A zone of another kind takes no change of records, whoever asks.
  if (zone.kind !== "primary") return "kind"
  if (!rights.write) return "role"
  return zone.state === "frozen" ? "frozen" : "off"
}

// One item of the menu of a record, in the order it shows.
export type RecordMenuItem = "edit" | "turnOff" | "turnOn" | "comment" | "remove"

// The types that a change of records refuses: the SOA moves by the scheme of
// the zone, an ANAME changes through an edit of the zone file, and a signer
// makes the rest.
const FIXED_TYPES = new Set(["SOA", "ANAME", "RRSIG", "NSEC", "DNSKEY", "NSEC3", "NSEC3PARAM"])

// What the menu of a record offers: "Edit" and "Turn off" for a record that
// is served, "Turn on" and "Edit comment" for one that is off, and "Remove".
// A record of a type that the route refuses gets no menu.
export function recordMenu(line: RecordLine, apex: string): RecordMenuItem[] {
  const { type } = splitRecord(line.record, apex)
  if (type === "" || FIXED_TYPES.has(type.toUpperCase())) return []
  // An edit of a record that is off would turn it on, so it has no "Edit".
  // "Edit comment" changes its comment alone.
  return line.off ? ["turnOn", "comment", "remove"] : ["edit", "turnOff", "remove"]
}

// What the menu of a row offers: "Remove zone" where takesChange holds, the
// line "Thaw the zone first." for a frozen primary zone, and no menu for a stub
// and for an account that cannot remove the zone. A member of a secondary catalog has a line that says where
// to remove it, because the server refuses to: its next sync would make it again.
export type RowMenu = "remove" | "thawFirst" | "removeAtPrimary" | "none"

export function rowMenu(row: Pick<ZoneRow, "kind" | "state" | "made_by">, rights: Pick<ZoneRights, "remove">): RowMenu {
  if (!rights.remove) return "none"
  if (row.made_by !== undefined) return "removeAtPrimary"
  if (takesChange(row)) return "remove"
  return row.kind === "primary" ? "thawFirst" : "none"
}

// One item of the menu of the page of a zone, in the order it shows.
export type ZoneMenuItem =
  | "turnOff"
  | "turnOn"
  | "freeze"
  | "importRecords"
  | "replace"
  | "updatesOnServer"
  | "convert"
  | "thaw"
  | "remove"
  | "thawFirst"
  | "removeAtPrimary"

// What each item of the menu takes. The line of a frozen zone stands for the turn, the change of kind
// and the removal, so it shows to an account that can do one of them.
const ITEM_NEEDS: Readonly<Record<ZoneMenuItem, (rights: ZoneRights) => boolean>> = {
  turnOff: (rights) => rights.settings,
  turnOn: (rights) => rights.settings,
  freeze: (rights) => rights.write,
  importRecords: (rights) => rights.write,
  replace: (rights) => rights.write,
  updatesOnServer: (rights) => rights.write,
  convert: (rights) => rights.settings,
  thaw: (rights) => rights.write,
  remove: (rights) => rights.remove,
  thawFirst: (rights) => rights.settings || rights.remove,
  removeAtPrimary: (rights) => rights.remove,
}

// What the menu of the page offers: the items that the zone takes and that the account can do.
export function zoneMenu(zone: MenuZone, rights: ZoneRights): ZoneMenuItem[] {
  return itemsOf(zone).filter((item) => ITEM_NEEDS[item](rights))
}

type MenuZone = Pick<ZoneRow, "kind" | "state" | "enabled" | "stub" | "made_by">

// The items that a zone takes. A stub gets "Change
// kind" alone, where the read names its source. A secondary gets "Turn off" or
// "Turn on", "Change kind" and "Remove zone". A member that a secondary catalog
// made gets the turn, and a line that says where to remove it, because the
// server refuses its change of kind and its removal. A primary zone that is not
// frozen gets "Turn off" or "Turn on", "Freeze", "Import records from a file"
// where it is on, "Replace records from a file", "Change kind", and "Remove
// zone". The import is a change of the records, which a zone that is off
// refuses. A zone that takes dynamic updates gets the line "Takes updates:
// replace its records on the server." in place of the replace, because the
// server refuses an import into it. A frozen zone gets "Thaw", and the line
// "Thaw the zone first." in place of the turn, the change of kind and the
// removal, which the server refuses for a frozen zone. A catalog zone gets
// "Turn off" or "Turn on" and "Remove zone" alone: the server builds its
// records, and refuses a freeze, an import, a replace and a change of kind.
// A secondary catalog gets the same: its records are a copy.
function itemsOf(zone: MenuZone): ZoneMenuItem[] {
  if (zone.kind === "stub") return zone.stub === undefined ? [] : ["convert"]
  if (zone.kind === "secondary") {
    const turn = zone.enabled ? "turnOff" : "turnOn"
    return zone.made_by === undefined ? [turn, "convert", "remove"] : [turn, "removeAtPrimary"]
  }
  if (zone.kind === "catalog" || zone.kind === "secondary_catalog")
    return [zone.enabled ? "turnOff" : "turnOn", "remove"]
  if (zone.kind !== "primary") return []
  if (!takesChange(zone)) return ["thaw", "thawFirst"]
  const replace = zone.state === "dynamic" ? "updatesOnServer" : "replace"
  if (!zone.enabled) return ["turnOn", "freeze", replace, "convert", "remove"]
  return ["turnOff", "freeze", "importRecords", replace, "convert", "remove"]
}

// The link target of the page of one zone, /zones/<id>/. The id of a zone
// holds no ".", so it can be in the path.
export function zoneHref(id: string) {
  return { to: "/zones/$id/", params: { id } } as const
}

// True when the read of a zone says that no zone has this id: a 404, or a 400
// for an id that the server cannot read. A new read cannot help.
export function zoneGone(problem: Problem): boolean {
  return problem.status === 404 || problem.status === 400
}

// The tabs of the page of a zone, the first one open. A kind with one part has none.
// "Signing" is there only where the server says that it can sign the zone.
export type ZoneTab = "members" | "records" | "settings" | "signing"

export function zoneTabs({ kind, can_sign: canSign }: Pick<ZoneRow, "kind" | "can_sign">): readonly ZoneTab[] {
  if (kind === "primary") return canSign === true ? ["records", "settings", "signing"] : ["records", "settings"]
  return kind === "catalog" || kind === "secondary_catalog" ? ["members", "records"] : []
}

// The tab of ?tab=. No parameter, and a word that no tab has, give the first tab.
export function zoneTab(tabs: readonly ZoneTab[], word: string | undefined): ZoneTab | undefined {
  return tabs.find((tab) => tab === word) ?? tabs[0]
}

// The tab in the address that holds the panel "Transfers and NOTIFY". A catalog zone and a secondary
// catalog have it in their first tab, which stays out of the address.
export function transfersTab(kind: string | undefined): ZoneTab | undefined {
  return kind === "primary" ? "settings" : undefined
}

// True where the page of the zone has the panel "Transfers and NOTIFY": a
// primary, a catalog zone, and a secondary zone or a secondary catalog, which
// pass their copy on. A member of a secondary catalog has none: a rule that
// its own file leaves out comes from its catalog, not from the DNS settings,
// so the panel would name the wrong source.
export function hasTransfers(zone: Pick<ZoneRow, "kind" | "made_by">): boolean {
  if (zone.kind === "primary" || zone.kind === "catalog") return true
  return copiesZone(zone.kind) && zone.made_by === undefined
}

// The id of the panel "Transfers and NOTIFY" on the page of a zone, which a
// link with ?panel=transfers opens.
export const TRANSFERS_PANEL_ID = "zone-transfers"

// What the page of a zone does with ?panel= of the address, which a link of
// another page writes, such as a line of the box "Not removed" of Shared keys.
// "none": the address names no panel. "wait": the zone or the OpenAPI document
// still reads, so the page does not know yet whether the panel shows. "show":
// take the key out of the address, then scroll to the panel, focus it and
// mark it. "drop": take the key out, and move no focus, because the page shows
// no such panel: a word that the console does not know, a zone that is gone,
// a first read that failed, a zone with no transfers panel (hasTransfers),
// or an OpenAPI document that does not read, which the panel
// needs. A later read that fails keeps the zone that the page had, so the
// panel still shows.
export type PanelStep = "none" | "wait" | "show" | "drop"

export function panelStep(
  panel: string | undefined,
  read: { zone: Pick<ZoneRow, "kind" | "made_by"> | null; problem: Problem | null; reading: boolean },
  api: "loading" | "error" | "ready",
): PanelStep {
  if (panel === undefined) return "none"
  if (panel !== "transfers") return "drop"
  if (read.problem !== null && zoneGone(read.problem)) return "drop"
  if (read.zone === null) return read.problem !== null && !read.reading ? "drop" : "wait"
  if (!hasTransfers(read.zone)) return "drop"
  if (api === "loading") return "wait"
  return api === "ready" ? "show" : "drop"
}
