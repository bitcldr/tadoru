// The rules of the panel "NS records" on the page of one primary zone: the
// lifetime of a new NS set of the zone, and where that value comes from.
// The component calls `t`, so this file gives keys of common.json and no
// English. The design is in docs/06-serve/01-zones.md, under "The NS
// records of a zone".
import { hasField } from "../../lib/api/capabilities.ts"
import type { OpenApiDocument } from "../../lib/api/openapi.ts"
import type { NsTtlRow, ZoneRow } from "../../lib/api/zones.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The row of the panel. The schema decides it, not the read (ADR-013), and
// a primary zone read by its id carries `ns_ttl`. A stub has none, so it
// gets no panel.
export function nsTtlRow(spec: OpenApiDocument, zone: Pick<ZoneRow, "ns_ttl">): NsTtlRow | null {
  if (!hasField(spec, "ZoneRow", "ns_ttl")) return null
  return zone.ns_ttl ?? null
}

// The value of the zone.toml of the zone, or "Not set" where the zone
// inherits it.
export function nsTtlValue(set: number | null): Phrase {
  return set === null ? { key: "settings.notSet", values: {} } : { key: "zones.nsTtl.seconds", values: { count: set } }
}

// The line under the value: the lifetime in force, from the zone itself, or
// from the chain of the server: `ns_ttl` of [zones], else the `default_ttl`
// of the zone, else that of [zones]. The read does not say which link of
// the chain gives it, so the line names the two places.
export function inForceLine(row: NsTtlRow): Phrase {
  const key = row.set === null ? "zones.nsTtl.inForceInherited" : "zones.nsTtl.inForceOwn"
  return { key, values: { count: row.in_force } }
}
