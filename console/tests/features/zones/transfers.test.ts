import assert from "node:assert/strict"
import { test } from "node:test"

import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import type { Role } from "../../../lib/session/store.ts"
import {
  canChangeTransfers,
  notifyChoice,
  transferChoice,
  transfersEdit,
  transfersNote,
  transfersRows,
} from "../../../features/zones/transfers.ts"
import { readFixture, withProbe, wordsTable } from "../../helpers.ts"

const fixture = readFixture()

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "static", ...parts }
}

// A copy of the fixture without one field of one schema: a server before it.
function without(spec: OpenApiDocument, schema: string, field: string): OpenApiDocument {
  const copy = structuredClone(spec)
  const properties = copy.components?.schemas?.[schema]?.properties
  assert.ok(properties && Object.hasOwn(properties, field), `${schema}.${field}`)
  delete properties[field]
  return copy
}

// The fixture and a later server that also has the two serials of the zone.
const withSerials = withProbe(withProbe(fixture, { kind: "field", schema: "ZoneRow", field: "served_serial" }), {
  kind: "field",
  schema: "ZoneRow",
  field: "first_serial",
})

test("the fixture has replication in ZoneRow, and transfer and notify in ReplicationRow", () => {
  assert.deepEqual(transfersRows(fixture), ["transfer", "notify"])
})

test("with no replication in ZoneRow, no row of the transfers and of NOTIFY shows", () => {
  assert.deepEqual(transfersRows(without(fixture, "ZoneRow", "replication")), [])
  assert.deepEqual(transfersRows(without(withSerials, "ZoneRow", "replication")), ["servedSerial", "firstSerial"])
})

test("with no transfer in ReplicationRow, that row does not show", () => {
  assert.deepEqual(transfersRows(without(fixture, "ReplicationRow", "transfer")), ["notify"])
})

test("with no notify in ReplicationRow, that row does not show", () => {
  assert.deepEqual(transfersRows(without(fixture, "ReplicationRow", "notify")), ["transfer"])
})

test("each serial row shows only where ZoneRow has its field", () => {
  assert.deepEqual(transfersRows(withSerials), ["transfer", "notify", "servedSerial", "firstSerial"])
  assert.deepEqual(transfersRows(without(withSerials, "ZoneRow", "served_serial")), [
    "transfer",
    "notify",
    "firstSerial",
  ])
  assert.deepEqual(transfersRows(without(withSerials, "ZoneRow", "first_serial")), [
    "transfer",
    "notify",
    "servedSerial",
  ])
})

test("a document with no schemas gives no row", () => {
  assert.deepEqual(transfersRows({}), [])
})

test("transferChoice gives the rules of the DNS settings, nobody, or the rules of the zone", () => {
  assert.equal(transferChoice(null), "dns")
  assert.equal(transferChoice({ allow: [] }), "nobody")
  assert.equal(transferChoice({ allow: [{ from: ["192.0.2.53"] }, { from: ["198.51.100.0/28"] }] }), "these")
})

test("notifyChoice gives the list of the DNS settings, nobody, or the servers of the zone", () => {
  assert.equal(notifyChoice(null), "dns")
  assert.equal(notifyChoice([]), "nobody")
  assert.equal(notifyChoice(["192.0.2.53:53", "[2001:db8::53]:5300"]), "these")
})

const ANAMES: NonNullable<ZoneRow["anames"]> = [{ owner: "home.arpa.", state: "fresh" }]

test("transfersNote names a zone that is off, a zone that is stopped, and a zone with ANAME records", () => {
  assert.deepEqual(transfersNote(zone({ serving: "off", enabled: false })), { key: "zones.transfers.off", values: {} })
  assert.deepEqual(transfersNote(zone({ serving: "stopped", reason: "witness-fenced: x" })), {
    key: "zones.transfers.stopped",
    values: {},
  })
  assert.deepEqual(transfersNote(zone({ anames: ANAMES })), { key: "zones.transfers.aname", values: {} })
})

test("a zone that is off and holds ANAME records gives the line of the zone that is off", () => {
  assert.deepEqual(transfersNote(zone({ serving: "off", enabled: false, anames: ANAMES })), {
    key: "zones.transfers.off",
    values: {},
  })
})

test("a zone at its files, an unsettled zone and a zone that serves as usual give no line", () => {
  assert.equal(transfersNote(zone({ serving: "at_files", reason: "x" })), null)
  assert.equal(transfersNote(zone({ serving: "unsettled", reason: "x" })), null)
  assert.equal(transfersNote(zone()), null)
  assert.equal(transfersNote(zone({ anames: [] })), null)
})

test("each key that transfersNote gives is a row of the words of the design", () => {
  const keys = new Set(wordsTable("docs/06-serve/04-zone-replication.md").map(([key]) => key))
  const notes = [zone({ serving: "off" }), zone({ serving: "stopped" }), zone({ anames: ANAMES })].map(transfersNote)
  for (const note of notes) {
    assert.ok(note !== null && keys.has(note.key), note?.key)
  }
})

const ROLES: readonly (Role | null)[] = ["admin", "operator", "viewer", null]

test("an operator and an admin change the transfers of a primary zone that is not frozen", () => {
  const expected: Record<string, boolean> = { admin: true, operator: true, viewer: false, null: false }
  for (const role of ROLES) {
    assert.equal(canChangeTransfers(zone(), role), expected[String(role)], String(role))
    assert.equal(canChangeTransfers(zone({ state: "dynamic" }), role), expected[String(role)], String(role))
  }
})

test("a zone that is off keeps its Edit", () => {
  assert.equal(canChangeTransfers(zone({ enabled: false, serving: "off" }), "operator"), true)
  assert.equal(transfersEdit(zone({ enabled: false, serving: "off" }), "operator"), "edit")
})

test("nobody changes the transfers of a frozen zone or of a stub", () => {
  for (const role of ROLES) {
    assert.equal(canChangeTransfers(zone({ state: "frozen" }), role), false, String(role))
    assert.equal(canChangeTransfers(zone({ kind: "stub" }), role), false, String(role))
  }
})

test("a writer of a frozen zone gets the line Thaw the zone first, and a viewer gets no line", () => {
  const frozen = zone({ state: "frozen", frozen_since: 1 })
  assert.equal(transfersEdit(frozen, "operator"), "thawFirst")
  assert.equal(transfersEdit(frozen, "admin"), "thawFirst")
  assert.equal(transfersEdit(frozen, "viewer"), "none")
  assert.equal(transfersEdit(frozen, null), "none")
  assert.equal(transfersEdit(zone(), "viewer"), "none")
  assert.equal(transfersEdit(zone(), "admin"), "edit")
})

test("a stub gets no Edit and no line, whoever asks", () => {
  for (const role of ROLES) {
    assert.equal(transfersEdit(zone({ kind: "stub" }), role), "none", String(role))
    assert.equal(transfersEdit(zone({ kind: "stub", state: "frozen" }), role), "none", String(role))
  }
})
