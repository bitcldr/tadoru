// The rules of the panel "Dynamic updates": what each part of a rule lets in, as the server reads it.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { UpdateAllowRow, UpdateRow, ZoneRow } from "../../../../lib/api/zones.ts"
import { type UpdateLine, updatesView } from "../../../../features/zones/updates/updates.ts"
import { readFixture } from "../../../helpers.ts"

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

const LAPTOPS: UpdateAllowRow = { from: ["192.168.1.2/32"], names: ["*.dhcp.home.arpa"], types: ["A", "DHCID"] }
const SIGNED: UpdateAllowRow = { key: ["admin.home.arpa"], names: ["home.arpa", "*.home.arpa"], types: ["*"] }

function viewOf(update: UpdateRow | undefined) {
  const view = updatesView(zone(update === undefined ? {} : { update }))
  assert.ok(view !== null)
  return view
}

function lineOf(rule: UpdateAllowRow): UpdateLine {
  const view = viewOf({ allow: [rule], aging: null })
  assert.ok(view.kind === "read")
  const [line] = view.rules
  assert.ok(line !== undefined)
  return line
}

const udpKey = (rule: UpdateAllowRow) => lineOf(rule).udp.key

test("a rule with no udp takes UDP with a key alone, and udp of the file wins", () => {
  assert.equal(udpKey(LAPTOPS), "zones.updates.udpNo")
  assert.equal(udpKey(SIGNED), "zones.updates.udpSigned")
  assert.equal(udpKey({ ...LAPTOPS, udp: true }), "zones.updates.udpForged")
  assert.equal(udpKey({ ...SIGNED, udp: false }), "zones.updates.udpNo")
})

test("null and an empty list both read as no rule", () => {
  for (const allow of [null, []]) {
    assert.deepEqual(viewOf({ allow, aging: null }), { kind: "read", rules: [], aging: null, more: false })
  }
})

test("a primary zone whose rules the server did not read is unread, and not a zone with no rule", () => {
  assert.deepEqual(viewOf(undefined), { kind: "unread" })
})

test("only a primary zone has the panel", () => {
  for (const kind of ["secondary", "secondary_catalog", "catalog", "stub", "local_root"] as const) {
    assert.equal(updatesView(zone({ kind })), null, kind)
  }
})

test("a key with no network says any address, and a network with a key says both", () => {
  assert.deepEqual(
    lineOf(SIGNED).who.map(({ key }) => key),
    ["settings.table.ruleKey", "zones.updates.anyAddress"],
  )
  assert.deepEqual(lineOf({ ...SIGNED, from: ["10.0.0.0/8", "2001:DB8::/32"] }).who, [
    { key: "settings.table.ruleFrom", values: { networks: "10.0.0.0/8, 2001:DB8::/32" } },
    { key: "settings.table.ruleAndKey", values: { keys: "admin.home.arpa", count: 1 } },
  ])
  assert.deepEqual(lineOf({ names: ["home.arpa"], types: ["A"] }).who, [{ key: "zones.updates.whoNobody", values: {} }])
})

test("a rule names the SOA record and the name servers of the zone with a key, the zone and the type", () => {
  assert.equal(lineOf(SIGNED).apex, true)
  assert.equal(lineOf({ ...SIGNED, names: ["Home.ARPA."], types: ["a", "ns"] }).apex, true)
  assert.equal(lineOf({ ...SIGNED, types: ["TYPE6"] }).apex, true)
  assert.equal(lineOf({ ...SIGNED, types: ["A", "TXT"] }).apex, false)
  assert.equal(lineOf({ ...SIGNED, names: ["*.home.arpa"] }).apex, false)
  // A rule by address never covers them, whatever its types.
  assert.equal(lineOf({ ...LAPTOPS, names: ["home.arpa"], types: ["*"] }).apex, false)
})

test("each name and each type of a rule shows, and a part that the console does not know has its mark", () => {
  const line = lineOf(LAPTOPS)
  assert.deepEqual([line.names, line.types, line.everyType, line.more], [LAPTOPS.names, LAPTOPS.types, false, false])
  assert.equal(lineOf(SIGNED).everyType, true)
  assert.equal(lineOf({ ...LAPTOPS, later: true } as UpdateAllowRow).more, true)
})

test("aging gives each time of the file, and the 7 days of the server for a time left out", () => {
  const view = viewOf({ allow: [SIGNED], aging: { no_refresh_interval: "36h", refresh_interval: null } })
  assert.deepEqual(view.kind === "read" ? view.aging : null, {
    noRefresh: { key: "zones.updates.agingWritten", values: { time: "36h" } },
    refresh: { key: "zones.updates.agingDefault", values: {} },
  })
  // The document of the server says which time applies, and the text of the panel copies it.
  const schema = readFixture().components?.schemas?.UpdateAgingRow as { description?: string } | undefined
  assert.match(String(schema?.description), /not the 7 days that apply then/)
})

test("the server reads zeros before the number of a type and escapes in a name, and so does the line of the zone itself", () => {
  const apex = (parts: Partial<UpdateAllowRow>) => lineOf({ ...SIGNED, names: ["home.arpa"], ...parts }).apex
  for (const type of ["TYPE2", "TYPE06", "type002", "TYPE6"]) assert.equal(apex({ types: [type] }), true, type)
  for (const type of ["TYPE60", "TYPE20", "TYPE16"]) assert.equal(apex({ types: [type] }), false, type)
  for (const name of ["\\104ome.arpa", "\\072OME.arpa.", "h\\ome.arpa"])
    assert.equal(apex({ names: [name] }), true, name)
  // An escaped dot stands inside a label, so this name is one label and not the zone.
  assert.equal(apex({ names: ["home\\.arpa"] }), false)
  assert.equal(apex({ names: ["home\\046arpa"] }), false)
})

test("a rule with no sender that the console knows never says nobody where it has more parts", () => {
  const rule = { names: ["home.arpa"], types: ["A"], client_certificate: ["laptop"] } as UpdateAllowRow
  assert.deepEqual(lineOf(rule).who, [{ key: "zones.updates.whoUnknown", values: {} }])
})

test("a read with no aging, or with one of another shape, is unknown and never off", () => {
  for (const update of [{ allow: null }, { allow: null, aging: "on" }, { allow: null, aging: {} }, null, "x"]) {
    const view = viewOf(update as unknown as UpdateRow)
    assert.ok(view.kind === "read")
    assert.deepEqual([view.aging, view.more], ["unknown", true])
  }
})

test("a part of the updates or of the aging that the console does not know gives the view its mark", () => {
  const more = (update: object) => {
    const view = viewOf(update as UpdateRow)
    return view.kind === "read" && view.more
  }
  const times = { no_refresh_interval: null, refresh_interval: null }
  assert.equal(more({ allow: null, aging: null, later: {} }), true)
  assert.equal(more({ allow: null, aging: { ...times, later: "1h" } }), true)
  assert.equal(more({ allow: [SIGNED], aging: times }), false)
})
