import assert from "node:assert/strict"
import { test } from "node:test"

import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import type { NsTtlRow, ZoneRow } from "../../../lib/api/zones.ts"
import { inForceLine, nsTtlRow, nsTtlValue } from "../../../features/zones/ns-ttl.ts"
import { english, readFixture } from "../../helpers.ts"

const fixture = readFixture()

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "static", ...parts }
}

const OWN: NsTtlRow = { set: 3600, in_force: 3600 }
const INHERITED: NsTtlRow = { set: null, in_force: 86400 }

function without(spec: OpenApiDocument, schema: string, field: string): OpenApiDocument {
  const copy = structuredClone(spec)
  const properties = copy.components?.schemas?.[schema]?.properties
  assert.ok(properties && Object.hasOwn(properties, field), `${schema}.${field}`)
  delete properties[field]
  return copy
}

test("nsTtlRow gives the row of a read that carries ns_ttl, with its value set or null", () => {
  assert.deepEqual(nsTtlRow(fixture, zone({ ns_ttl: OWN })), OWN)
  assert.deepEqual(nsTtlRow(fixture, zone({ ns_ttl: INHERITED })), INHERITED)
})

test("nsTtlRow gives no row for a stub, whose read has no ns_ttl, and none for a server whose schema lacks it", () => {
  assert.equal(nsTtlRow(fixture, zone({ kind: "stub" })), null)
  assert.equal(nsTtlRow(without(fixture, "ZoneRow", "ns_ttl"), zone({ ns_ttl: OWN })), null)
})

test("nsTtlValue gives the seconds of the zone, 0 included, or Not set", () => {
  assert.deepEqual(nsTtlValue(3600), { key: "zones.nsTtl.seconds", values: { count: 3600 } })
  assert.deepEqual(nsTtlValue(0), { key: "zones.nsTtl.seconds", values: { count: 0 } })
  assert.deepEqual(nsTtlValue(null), { key: "settings.notSet", values: {} })
})

test("inForceLine says the value in force, and whether the zone sets it or inherits it", () => {
  assert.deepEqual(inForceLine(OWN), { key: "zones.nsTtl.inForceOwn", values: { count: 3600 } })
  assert.deepEqual(inForceLine(INHERITED), { key: "zones.nsTtl.inForceInherited", values: { count: 86400 } })
})

test("each key that the row gives has a text, with a form for one", () => {
  const keys = [nsTtlValue(1).key, inForceLine(OWN).key, inForceLine(INHERITED).key]
  for (const key of keys) {
    assert.equal(typeof english(key), "string", key)
    assert.equal(typeof english(`${key}_one`), "string", `${key}_one`)
  }
  assert.equal(typeof english("settings.notSet"), "string")
})
