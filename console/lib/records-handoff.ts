// The rules of the lines that "Add to a zone" of the DNS client hands to the page of a zone
// (ADR-080): who holds them, and when the page of the zone takes them. The context of
// contexts/records-handoff.tsx and the page of a zone only wire these rules.
import type { ZoneRow } from "./api/zones.ts"
import { canWrite, type Role } from "./session/store.ts"
import { canChangeRecords } from "./zone-rights.ts"

// The id of the zone and the `zone_line` of each picked record, and nothing else. The words test
// of the DNS client holds this type to those two fields.
export type RecordsHanded = { zone: string; lines: readonly string[] }

// The lines with the identity of the account that handed them, or null.
export type HandoffState = { owner: string; handed: RecordsHanded } | null

// The state after a hand-over. With no session, nothing is held.
export function given(owner: string | null, handed: RecordsHanded): HandoffState {
  return owner === null ? null : { owner, handed }
}

// The state for the session that runs now. A log out or another account drops the lines, so the
// same account that logs in again does not get them back.
export function forOwner(state: HandoffState, owner: string | null): HandoffState {
  return state !== null && state.owner !== owner ? null : state
}

// The state after the page of a zone is done with these lines. A newer hand-over stays.
export function released(state: HandoffState, handed: RecordsHanded): HandoffState {
  return state?.handed === handed ? null : state
}

// Why the page of a zone did not take the lines.
export type HandoffRefusal = "gone" | "kind" | "role" | "frozen" | "off"

// What the page of zone `id` does with the lines that the handoff holds: nothing yet, take them
// into its draft, or let them go with the reason. `taken` is the hand-over that the page already
// took, so the lines go in once. The page waits for its zone, and takes the lines only where the
// role can change its records (canChangeRecords).
export type HandoffStep =
  | { kind: "wait" }
  | { kind: "take"; handed: RecordsHanded }
  | { kind: "refuse"; handed: RecordsHanded; why: HandoffRefusal }

export function handoffStep(
  held: RecordsHanded | null,
  taken: RecordsHanded | null,
  id: string,
  zone: Pick<ZoneRow, "kind" | "state" | "enabled"> | null,
  gone: boolean,
  role: Role | null,
): HandoffStep {
  if (held === null || held === taken || held.zone !== id) return { kind: "wait" }
  if (gone) return { kind: "refuse", handed: held, why: "gone" }
  if (zone === null) return { kind: "wait" }
  if (canChangeRecords(zone, role)) return { kind: "take", handed: held }
  const why: HandoffRefusal =
    zone.kind !== "primary"
      ? "kind"
      : role === null || !canWrite(role)
        ? "role"
        : zone.state === "frozen"
          ? "frozen"
          : "off"
  return { kind: "refuse", handed: held, why }
}
