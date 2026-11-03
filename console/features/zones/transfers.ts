// The rules of the panel "Transfers and NOTIFY" on the page of one primary
// zone: which rows the panel shows, the choice of each setting, the line
// under the rows, and who can change the settings. The component calls `t`,
// so this file gives keys of common.json and no English. The design is in
// docs/06-serve/04-zone-replication.md, under "The page of one zone".
import { hasField } from "../../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
import type { ServerSettings } from "../../lib/api/settings.ts"
import type { ReplicationRow, ZoneRow } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { canWrite, type Role } from "../../lib/session/store.ts"
import { canChangeZone } from "./view.ts"

// One row of the panel, in the order of the panel.
export type TransfersRow = "transfer" | "notify" | "servedSerial" | "firstSerial"

// The fields of the schema that each row needs. The schema decides each row,
// not the read (ADR-013): a server that does not know a field gives no row
// for it.
const ROW_FIELDS: readonly { row: TransfersRow; fields: readonly (readonly [string, string])[] }[] = [
  {
    row: "transfer",
    fields: [
      ["ZoneRow", "replication"],
      ["ReplicationRow", "transfer"],
    ],
  },
  {
    row: "notify",
    fields: [
      ["ZoneRow", "replication"],
      ["ReplicationRow", "notify"],
    ],
  },
  { row: "servedSerial", fields: [["ZoneRow", "served_serial"]] },
  { row: "firstSerial", fields: [["ZoneRow", "first_serial"]] },
]

// The rows that the server can fill, in the order of the panel. The panel
// shows where it has one row at least.
export function transfersRows(spec: OpenApiDocument): TransfersRow[] {
  return ROW_FIELDS.filter(({ fields }) => fields.every(([schema, field]) => hasField(spec, schema, field))).map(
    ({ row }) => row,
  )
}

// The choice of one setting of zone.toml. `dns` takes the value of [zones]
// in the DNS settings. `nobody` names nobody, whatever [zones] says. `these`
// names the rules or the servers of the zone.
export type Choice = "dns" | "nobody" | "these"

// null takes the rules of [zones]. A table with no rule closes the zone.
export function transferChoice(transfer: ReplicationRow["transfer"]): Choice {
  if (transfer === null) return "dns"
  return transfer.allow.length === 0 ? "nobody" : "these"
}

// null takes the list of [zones]. An empty list notifies nobody.
export function notifyChoice(notify: ReplicationRow["notify"]): Choice {
  if (notify === null) return "dns"
  return notify.length === 0 ? "nobody" : "these"
}

// A row of the panel that the read of the zone fills: its setting, its
// choice, and the entries of the zone under "Only these rules" or "Only
// these servers". An entry of a rule is its networks, joined with ", ".
export type TransfersLine = { row: "transfer" | "notify"; choice: Choice; entries: readonly string[] }

// The rows of the transfers and of NOTIFY, in the order of the panel. A
// primary zone read by its id always carries `replication`. A read without
// it, such as a stub, gives no row. The two serial rows are not here, because
// the read of the zone does not carry the serials yet.
export function transfersLines(
  rows: readonly TransfersRow[],
  replication: ReplicationRow | undefined,
): TransfersLine[] {
  if (replication === undefined) return []
  return rows.flatMap((row): TransfersLine[] => {
    if (row === "transfer") {
      const { transfer } = replication
      return [{ row, choice: transferChoice(transfer), entries: rulesOf(transfer?.allow ?? []) }]
    }
    if (row === "notify") return [{ row, choice: notifyChoice(replication.notify), entries: replication.notify ?? [] }]
    return []
  })
}

// The panel reads GET /api/server only where a row takes the value of
// [zones].
export function readsDnsSettings(lines: readonly TransfersLine[]): boolean {
  return lines.some((line) => line.choice === "dns")
}

// The entries of [zones] in the DNS settings for a row that takes them: the
// networks of each rule, or the servers to notify. No rule and no server
// give no entry, and the row then says "Nobody".
export function dnsEntries(row: TransfersLine["row"], settings: ServerSettings): readonly string[] {
  const zones = settings.zones
  return row === "transfer" ? rulesOf(zones?.transfer?.allow ?? []) : (zones?.notify ?? [])
}

// What a row that takes the value of [zones] shows, from the read of
// GET /api/server. `entries` is a read that worked. `stale` keeps the
// entries of an older read after a later read failed, with the line of the
// failure under them, so old rules never show as if they were new. `failed`
// is a first read that failed, and `loading` a first read that runs.
export type DnsView =
  | { kind: "entries"; entries: readonly string[] }
  | { kind: "stale"; entries: readonly string[] }
  | { kind: "failed" }
  | { kind: "loading" }

export function dnsView(
  row: TransfersLine["row"],
  read: { data: { settings: ServerSettings } | undefined; error: unknown },
): DnsView {
  const { data, error } = read
  if (data === undefined) return error ? { kind: "failed" } : { kind: "loading" }
  const entries = dnsEntries(row, data.settings)
  return error ? { kind: "stale", entries } : { kind: "entries", entries }
}

function rulesOf(rules: readonly { from: readonly string[] }[]): string[] {
  return rules.map((rule) => rule.from.join(", "))
}

// The label of each row, and the word of each choice.
export const ROW_LABELS = { transfer: "zones.transfers.who", notify: "zones.transfers.notify" } as const

export const CHOICE_WORDS = {
  transfer: { dns: "zones.transfers.fromDns", nobody: "zones.transfers.nobody", these: "zones.transfers.theseRules" },
  notify: {
    dns: "zones.transfers.listFromDns",
    nobody: "zones.transfers.nobody",
    these: "zones.transfers.theseServers",
  },
} as const

// The line under the rows, by the first rule that holds: a zone that is
// off, a zone that is stopped, then a zone with ANAME records, which no
// transfer carries. The server documents no rule for the other values of
// `serving`, so they give no line, as a zone that serves as usual does.
export function transfersNote(zone: Pick<ZoneRow, "serving" | "anames">): Phrase | null {
  if (zone.serving === "off") return { key: "zones.transfers.off", values: {} }
  if (zone.serving === "stopped") return { key: "zones.transfers.stopped", values: {} }
  if (zone.anames !== undefined && zone.anames.length > 0) return { key: "zones.transfers.aname", values: {} }
  return null
}

// An `operator` or an `admin` changes the settings of a primary zone that is
// not frozen, because the route refuses a stub and a frozen zone. A zone
// that is off can change them.
export function canChangeTransfers(zone: Pick<ZoneRow, "kind" | "state">, role: Role | null): boolean {
  return role !== null && canChangeZone(zone, role)
}

// What the panel offers in its header: "Edit" where canChangeTransfers
// holds, the line "Thaw the zone first." for a writer of a frozen primary
// zone, and nothing for a viewer and for a stub.
export type TransfersEdit = "edit" | "thawFirst" | "none"

export function transfersEdit(zone: Pick<ZoneRow, "kind" | "state">, role: Role | null): TransfersEdit {
  if (canChangeTransfers(zone, role)) return "edit"
  // A writer of a primary zone that cannot change it holds a frozen zone.
  return role !== null && canWrite(role) && zone.kind === "primary" ? "thawFirst" : "none"
}
