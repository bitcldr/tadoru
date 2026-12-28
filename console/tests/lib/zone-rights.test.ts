import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../lib/api/zones.ts"
import { canChangeRecords, takesChange, zoneRights } from "../../lib/zone-rights.ts"
import { ADMIN, NONE, OPERATOR, sessionOf, VIEWER, ZONE_OWNER, ZONE_WRITER } from "../helpers.ts"

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return {
    id: "home-arpa",
    name: "home.arpa.",
    kind: "primary",
    enabled: true,
    signed: false,
    state: "dynamic",
    ...parts,
  }
}

test("the rights on a zone come from the section, and a right on the zone gives no settings", () => {
  const all = { write: true, settings: true, remove: true }
  const none = { write: false, settings: false, remove: false }
  assert.deepEqual([ADMIN, OPERATOR, VIEWER, NONE], [all, all, none, none])
  assert.deepEqual(ZONE_WRITER, { write: true, settings: false, remove: false })
  assert.deepEqual(ZONE_OWNER, { write: true, settings: false, remove: true })
  const section = sessionOf("limited", { sections: [{ section: "zones", level: "modify" }] })
  assert.deepEqual(zoneRights(section, "home.arpa."), { write: true, settings: true, remove: false })
  const other = sessionOf("limited", { zones: [{ zone: "home.arpa.", level: "delete" }] })
  assert.deepEqual(zoneRights(other, "lab.home.arpa."), none)
  assert.deepEqual(zoneRights(other, "Home.Arpa"), ZONE_OWNER)
})

test("takesChange holds on a primary zone that is not frozen, a secondary and both kinds of catalog", () => {
  for (const kind of ["primary", "catalog", "secondary", "secondary_catalog"] as const) {
    assert.equal(takesChange(zone({ kind, state: "static" })), true, kind)
  }
  assert.equal(takesChange(zone({ kind: "stub" })), false)
  assert.equal(takesChange(zone({ kind: "local_root", state: "static" })), false)
  assert.equal(takesChange(zone({ state: "frozen" })), false)
})

test("canChangeRecords holds for a writer on a primary zone that is on and not frozen", () => {
  assert.equal(canChangeRecords(zone(), OPERATOR), true)
  assert.equal(canChangeRecords(zone({ state: "static" }), ADMIN), true)
  assert.equal(canChangeRecords(zone(), VIEWER), false)
  assert.equal(canChangeRecords(zone(), NONE), false)
  assert.equal(canChangeRecords(zone(), ZONE_WRITER), true)
  assert.equal(canChangeRecords(zone({ kind: "catalog", state: "static" }), ADMIN), false)
  assert.equal(canChangeRecords(zone({ kind: "secondary", state: "static" }), ADMIN), false)
  assert.equal(canChangeRecords(zone({ kind: "stub", state: "static" }), ADMIN), false)
  assert.equal(canChangeRecords(zone({ state: "frozen" }), ADMIN), false)
  assert.equal(canChangeRecords(zone({ enabled: false }), ADMIN), false)
})
