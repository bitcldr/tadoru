// Who can change a zone and its records. The Zones page and the DNS client both
// read these rules, and a feature imports no other feature, so they live in the
// core.
import type { ZoneRow } from "./api/zones.ts"
import { canWrite, type Role } from "./session/store.ts"

// "Remove zone", "Turn off" and "Turn on" are for an `operator` or an `admin`
// on a primary zone that is not frozen, or on a catalog zone, because the
// routes refuse a stub and a frozen zone. Freeze and thaw have their own
// rule: the page offers one of the two to a primary zone.
export function canChangeZone(row: Pick<ZoneRow, "kind" | "state">, role: Role): boolean {
  return canWrite(role) && (row.kind === "primary" || row.kind === "catalog") && row.state !== "frozen"
}

// The records of a zone change through the draft for an `operator` or an
// `admin`, on a primary zone that is on and not frozen. The route refuses a
// stub, a catalog zone, whose records the server builds, a frozen zone and a
// zone that is off.
export function canChangeRecords(zone: Pick<ZoneRow, "kind" | "state" | "enabled">, role: Role | null): boolean {
  return role !== null && zone.kind === "primary" && canChangeZone(zone, role) && zone.enabled
}
