// Who can change a zone and its records. The Zones page and the DNS client both
// read these rules, and a feature imports no other feature, so they live in the
// core.
import type { ZoneRow } from "./api/zones.ts"
import { canWrite, type Role } from "./session/store.ts"

const CHANGED: ReadonlySet<ZoneRow["kind"]> = new Set(["primary", "catalog", "secondary", "secondary_catalog"])

// "Remove zone", "Turn off" and "Turn on" are for an `operator` or an `admin`
// on a primary zone that is not frozen, on a catalog zone, on a secondary zone, or on a secondary
// catalog, because the routes refuse a stub and a frozen zone. The server refuses the removal of a
// member of a secondary catalog, which its menu says. Freeze and thaw have their own
// rule: the page offers one of the two to a primary zone.
export function canChangeZone(row: Pick<ZoneRow, "kind" | "state">, role: Role): boolean {
  return canWrite(role) && CHANGED.has(row.kind) && row.state !== "frozen"
}

// The records of a zone change through the draft for an `operator` or an
// `admin`, on a primary zone that is on and not frozen. The route refuses a
// stub, a catalog zone, whose records the server builds, a frozen zone and a
// zone that is off.
export function canChangeRecords(zone: Pick<ZoneRow, "kind" | "state" | "enabled">, role: Role | null): boolean {
  return role !== null && zone.kind === "primary" && canChangeZone(zone, role) && zone.enabled
}
