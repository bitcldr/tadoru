import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../lib/api/zones.ts"
import { canChangeRecords, canChangeZone } from "../../lib/zone-rights.ts"

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "dynamic", ...parts }
}

test("canChangeZone is for an operator and an admin on a primary zone that is not frozen", () => {
  assert.equal(canChangeZone(zone(), "viewer"), false)
  assert.equal(canChangeZone(zone(), "operator"), true)
  assert.equal(canChangeZone(zone(), "admin"), true)
  assert.equal(canChangeZone(zone({ kind: "stub" }), "admin"), false)
  assert.equal(canChangeZone(zone({ state: "frozen" }), "admin"), false)
})

test("canChangeZone holds for a writer on a secondary and on both kinds of catalog, and canChangeRecords never does", () => {
  for (const kind of ["catalog", "secondary", "secondary_catalog"] as const) {
    const catalog = zone({ kind, state: "static" })
    assert.equal(canChangeZone(catalog, "operator"), true, kind)
    assert.equal(canChangeZone(catalog, "viewer"), false, kind)
    assert.equal(canChangeRecords(catalog, "admin"), false, kind)
  }
  assert.equal(canChangeZone(zone({ kind: "local_root", state: "static" }), "admin"), false)
})

test("canChangeRecords holds for a writer on a primary zone that is on and not frozen", () => {
  assert.equal(canChangeRecords(zone(), "operator"), true)
  assert.equal(canChangeRecords(zone({ state: "static" }), "admin"), true)
  assert.equal(canChangeRecords(zone(), "viewer"), false)
  assert.equal(canChangeRecords(zone(), null), false)
  assert.equal(canChangeRecords(zone({ kind: "stub", state: "static" }), "admin"), false)
  assert.equal(canChangeRecords(zone({ state: "frozen" }), "admin"), false)
  assert.equal(canChangeRecords(zone({ enabled: false }), "admin"), false)
})
