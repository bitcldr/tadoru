// The rules of the panel "Transfers and NOTIFY" on the page of one primary
// zone: which rows the panel shows, the choice of each setting, the line
// under the rows, and who can change the settings. The component calls `t`,
// so this file gives keys of common.json and no English. The design is in
// docs/06-serve/04-zone-replication.md, under "The page of one zone".
import { hasField } from "../../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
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
