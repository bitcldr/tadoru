// What an account can do with a zone and its records. The Zones page and the DNS client both
// read these rules, and a feature imports no other feature, so they live in the
// core.
import type { ZoneRow } from "./api/zones.ts"
import { can, canZone } from "./session/rights.ts"
import type { Session } from "./session/store.ts"

// `write` changes the records, freezes, thaws and refreshes the zone, and takes a right on this one
// zone. `settings` changes the settings of the zone, turns it off and on, and changes its kind. The
// server gives that by the section "zones" alone, because a setting of a zone can reach past its
// records. `remove` removes the zone, and a right on the one zone can give it.
export type ZoneRights = { write: boolean; settings: boolean; remove: boolean }

export function zoneRights(session: Session | null, name: string): ZoneRights {
  return {
    write: canZone(session, name, "modify"),
    settings: can(session, "zones", "modify"),
    remove: canZone(session, name, "delete"),
  }
}

const CHANGED: ReadonlySet<ZoneRow["kind"]> = new Set(["primary", "catalog", "secondary", "secondary_catalog"])

// Whether the zone takes "Remove zone", "Turn off" and "Turn on": a primary zone that is not frozen, a
// catalog zone, a secondary zone, or a secondary catalog, because the routes refuse a stub and a frozen
// zone. The server refuses the removal of a member of a secondary catalog, which its menu says. Freeze
// and thaw have their own rule: the page offers one of the two to a primary zone.
export function takesChange(row: Pick<ZoneRow, "kind" | "state">): boolean {
  return CHANGED.has(row.kind) && row.state !== "frozen"
}

// The records of a zone change through the draft for an account with `write`, on a primary zone that is
// on and not frozen. The route refuses a stub, a catalog zone, whose records the server builds, a frozen
// zone and a zone that is off.
export function canChangeRecords(
  zone: Pick<ZoneRow, "kind" | "state" | "enabled">,
  rights: Pick<ZoneRights, "write">,
): boolean {
  return rights.write && zone.kind === "primary" && takesChange(zone) && zone.enabled
}
