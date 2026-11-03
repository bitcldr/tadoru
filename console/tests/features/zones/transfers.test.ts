import assert from "node:assert/strict"
import { test } from "node:test"

import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import type { Role } from "../../../lib/session/store.ts"
import type { ServerSettings } from "../../../lib/api/settings.ts"
import {
  CHOICE_WORDS,
  canChangeTransfers,
  dnsEntries,
  dnsView,
  notifyChoice,
  readsDnsSettings,
  ROW_LABELS,
  transferChoice,
  transfersEdit,
  transfersLines,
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

const RULES = [{ from: ["192.0.2.53", "2001:db8::53"] }, { from: ["198.51.100.0/28"] }]

test("transfersLines gives each row of the read with its choice and the entries of the zone", () => {
  assert.deepEqual(transfersLines(["transfer", "notify"], { transfer: { allow: RULES }, notify: ["192.0.2.53:53"] }), [
    { row: "transfer", choice: "these", entries: ["192.0.2.53, 2001:db8::53", "198.51.100.0/28"] },
    { row: "notify", choice: "these", entries: ["192.0.2.53:53"] },
  ])
  assert.deepEqual(transfersLines(["transfer", "notify"], { transfer: { allow: [] }, notify: [] }), [
    { row: "transfer", choice: "nobody", entries: [] },
    { row: "notify", choice: "nobody", entries: [] },
  ])
  assert.deepEqual(transfersLines(["transfer", "notify"], { transfer: null, notify: null }), [
    { row: "transfer", choice: "dns", entries: [] },
    { row: "notify", choice: "dns", entries: [] },
  ])
})

test("transfersLines keeps only the rows that the schema gives", () => {
  const replication = { transfer: null, notify: [] }
  assert.deepEqual(
    transfersLines(["notify"], replication).map((line) => line.row),
    ["notify"],
  )
  assert.deepEqual(
    transfersLines(["transfer", "servedSerial", "firstSerial"], replication).map((line) => line.row),
    ["transfer"],
  )
  assert.deepEqual(transfersLines([], replication), [])
})

test("a read without replication gives no row", () => {
  assert.deepEqual(transfersLines(["transfer", "notify"], undefined), [])
})

test("the panel reads the DNS settings only where a row takes the value of [zones]", () => {
  const lines = (replication: ZoneRow["replication"]) => transfersLines(["transfer", "notify"], replication)
  assert.equal(readsDnsSettings(lines({ transfer: null, notify: [] })), true)
  assert.equal(readsDnsSettings(lines({ transfer: { allow: [] }, notify: null })), true)
  assert.equal(readsDnsSettings(lines({ transfer: { allow: RULES }, notify: ["192.0.2.53:53"] })), false)
  assert.equal(readsDnsSettings(lines({ transfer: { allow: [] }, notify: [] })), false)
  assert.equal(readsDnsSettings([]), false)
})

test("dnsEntries gives the rules and the servers of [zones], and none where the DNS settings name none", () => {
  const settings: ServerSettings = { zones: { transfer: { allow: RULES }, notify: ["[2001:db8::53]:5300"] } }
  assert.deepEqual(dnsEntries("transfer", settings), ["192.0.2.53, 2001:db8::53", "198.51.100.0/28"])
  assert.deepEqual(dnsEntries("notify", settings), ["[2001:db8::53]:5300"])
  for (const empty of [{}, { zones: null }, { zones: {} }, { zones: { transfer: null, notify: [] } }]) {
    assert.deepEqual(dnsEntries("transfer", empty), [], JSON.stringify(empty))
    assert.deepEqual(dnsEntries("notify", empty), [], JSON.stringify(empty))
  }
  assert.deepEqual(dnsEntries("transfer", { zones: { transfer: { allow: null } } }), [])
})

test("dnsView gives the entries of a read that worked, and a gray line while the first read runs", () => {
  const settings: ServerSettings = { zones: { transfer: { allow: RULES }, notify: [] } }
  assert.deepEqual(dnsView("transfer", { data: { settings }, error: null }), {
    kind: "entries",
    entries: ["192.0.2.53, 2001:db8::53", "198.51.100.0/28"],
  })
  assert.deepEqual(dnsView("notify", { data: { settings }, error: null }), { kind: "entries", entries: [] })
  assert.deepEqual(dnsView("transfer", { data: undefined, error: null }), { kind: "loading" })
})

test("dnsView names a first read that failed, and keeps the old entries of a later read that failed as stale", () => {
  const problem = { type: "about:blank", title: "Bad Gateway", status: 502 }
  assert.deepEqual(dnsView("transfer", { data: undefined, error: problem }), { kind: "failed" })
  const settings: ServerSettings = { zones: { transfer: { allow: RULES } } }
  assert.deepEqual(dnsView("transfer", { data: { settings }, error: problem }), {
    kind: "stale",
    entries: ["192.0.2.53, 2001:db8::53", "198.51.100.0/28"],
  })
})

test("each label and each word of a choice is a row of the words of the design", () => {
  const keys = new Set(wordsTable("docs/06-serve/04-zone-replication.md").map(([key]) => key))
  const words = [
    ...Object.values(ROW_LABELS),
    ...Object.values(CHOICE_WORDS).flatMap((choices) => Object.values(choices)),
  ]
  for (const key of words) assert.ok(keys.has(key), key)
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
