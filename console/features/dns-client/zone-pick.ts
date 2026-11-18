// The rules of "Add to a zone" of the DNS client: the records that the drawer offers, the reason of
// each other record, the zones that can take them, and the zone that the drawer starts on. The
// design is in docs/07-parity/04-tools.md, under "Add to a zone". This file gives keys of
// common.json and no English.
import type { DnsClientMessage } from "../../lib/api/dns-client.ts"
import type { ZoneRow } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { RecordParts } from "../../lib/record-line.ts"
import type { Role } from "../../lib/session/store.ts"
import { canChangeRecords } from "../../lib/zone-rights.ts"
import { recordParts } from "./reply.ts"

// The sections whose records can go into a zone. A question is not a record.
const SECTIONS = ["answer", "authority", "additional"] as const

export type PickSection = (typeof SECTIONS)[number]

// A record that a zone can hold: its place, its parts, and `line`, the `zone_line` of the server,
// which is all that the handoff carries.
export type Pickable = { id: string; section: PickSection; parts: RecordParts; line: string }

// A record that no zone can hold, with its reason.
export type Barred = { id: string; parts: RecordParts; reason: Phrase }

export type Picks = { records: Pickable[]; barred: Barred[]; start: string[] }

const REASONS = new Set(["class", "soa", "signer-type", "opt", "not-data", "data"])

// The records of a message, in the order of their sections. The records of "Answer" start picked.
// A record with neither `zone_line` nor `not_addable` is not offered and gets no reason.
export function picksOf(message: DnsClientMessage): Picks {
  const records: Pickable[] = []
  const barred: Barred[] = []
  for (const section of SECTIONS) {
    message[section].forEach((record, index) => {
      const id = `${section}-${index}`
      const parts = recordParts(record)
      if (typeof record.zone_line === "string" && record.zone_line !== "") {
        records.push({ id, section, parts, line: record.zone_line })
      } else if (record.not_addable !== undefined && record.not_addable !== null) {
        barred.push({ id, parts, reason: reasonOf(record.not_addable) })
      }
    })
  }
  return { records, barred, start: records.filter((record) => record.section === "answer").map((record) => record.id) }
}

// Whether the message has a record that a zone can hold, so "Add to a zone" shows.
export function canAdd(message: DnsClientMessage): boolean {
  return picksOf(message).records.length > 0
}

// The words of a reason. A reason of a later server shows as it came.
export function reasonOf(reason: string): Phrase {
  return REASONS.has(reason)
    ? { key: `dnsClient.add.reason.${reason}`, values: {} }
    : { key: "dnsClient.add.reason.other", values: { reason } }
}

// The zones that can take a change of their records for this role, by name.
export function zoneChoices(zones: readonly ZoneRow[], role: Role | null): ZoneRow[] {
  return zones.filter((zone) => canChangeRecords(zone, role)).sort((a, b) => plain(a.name).localeCompare(plain(b.name)))
}

// The zone with the longest name that holds every name, or null where no zone holds them all.
// A name and an apex compare without case and without a final dot.
export function zoneFor(names: readonly string[], zones: readonly ZoneRow[]): ZoneRow | null {
  if (names.length === 0) return null
  let best: ZoneRow | null = null
  for (const zone of zones) {
    const apex = plain(zone.name)
    const holds = names.every((name) => inside(plain(name), apex))
    if (holds && (best === null || apex.length > plain(best.name).length)) best = zone
  }
  return best
}

// The lines of the picked records, in the order of the message.
export function pickedLines(records: readonly Pickable[], picked: ReadonlySet<string>): string[] {
  return records.filter((record) => picked.has(record.id)).map((record) => record.line)
}

export type PickErrors = { records?: Phrase; zone?: Phrase }

// The errors of the drawer, or null where it can open the zone.
export function pickErrors(count: number, zone: string | null): PickErrors | null {
  const errors: PickErrors = {}
  if (count === 0) errors.records = { key: "dnsClient.add.pickOne", values: {} }
  if (zone === null) errors.zone = { key: "dnsClient.add.pickZone", values: {} }
  return errors.records === undefined && errors.zone === undefined ? null : errors
}

function plain(name: string): string {
  const lower = name.toLowerCase()
  return lower.endsWith(".") ? lower.slice(0, -1) : lower
}

// The root holds every name.
function inside(name: string, apex: string): boolean {
  return apex === "" || name === apex || name.endsWith(`.${apex}`)
}
