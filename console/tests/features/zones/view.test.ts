import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../../lib/api/zones.ts"
import { DAY_MS, HOUR_MS } from "../../../lib/hours.ts"
import {
  canChangeRecords,
  canChangeZone,
  draftWaits,
  recordMenu,
  turnOnToEdit,
  rowMenu,
  zoneMenu,
  forgottenFreeze,
  idFromName,
  insideZone,
  lineTypeInfoKey,
  needsAddresses,
  oneLabel,
  labeledParts,
  splitRecord,
  zoneRows,
  zoneState,
} from "../../../features/zones/view.ts"

const NOW = Date.UTC(2026, 9, 21, 12, 0, 0)
const NOW_S = NOW / 1000

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "dynamic", ...parts }
}

const frozenAgo = (ms: number, parts: Partial<ZoneRow> = {}) =>
  zone({ state: "frozen", frozen_since: NOW_S - ms / 1000, ...parts })

test("zoneState of a stub is gray whatever its state says", () => {
  assert.deepEqual(zoneState(zone({ kind: "stub", state: "static" }), NOW), {
    word: { key: "zones.stateWord.stub", values: {} },
    color: null,
  })
  assert.equal(zoneState(frozenAgo(DAY_MS, { kind: "stub" }), NOW).color, null)
})

test("zoneState of each serving", () => {
  const word = (serving: ZoneRow["serving"]) => zoneState(zone({ serving }), NOW)
  assert.deepEqual(word("off"), { word: { key: "zones.stateWord.off", values: {} }, color: null })
  assert.deepEqual(word("stopped"), { word: { key: "zones.stateWord.stopped", values: {} }, color: "crimson" })
  assert.deepEqual(word("at_files"), { word: { key: "zones.stateWord.atFiles", values: {} }, color: "crimson" })
  assert.deepEqual(word("unsettled"), { word: { key: "zones.stateWord.unsettled", values: {} }, color: "ochre" })
})

test("zoneState of a serving that a newer server sends shows its word in ochre", () => {
  assert.deepEqual(zoneState(zone({ serving: "paused" as ZoneRow["serving"] }), NOW), {
    word: { key: "zones.stateWord.other", values: { state: "paused" } },
    color: "ochre",
  })
})

test("zoneState of each state", () => {
  assert.deepEqual(zoneState(zone({ state: "dynamic" }), NOW), {
    word: { key: "zones.stateWord.dynamic", values: {} },
    color: "pine",
  })
  assert.deepEqual(zoneState(zone({ state: "static" }), NOW), {
    word: { key: "zones.stateWord.static", values: {} },
    color: "pine",
  })
  assert.deepEqual(zoneState(frozenAgo(2 * DAY_MS), NOW), {
    word: { key: "zones.stateWord.frozen", values: { time: "2 days" } },
    color: "ochre",
  })
})

test("zoneState of an unknown state shows the word of the server in ochre", () => {
  assert.deepEqual(zoneState(zone({ state: "settling" as ZoneRow["state"] }), NOW), {
    word: { key: "zones.stateWord.other", values: { state: "settling" } },
    color: "ochre",
  })
})

test("zoneState of a frozen zone with no time shows the word of the server", () => {
  assert.deepEqual(zoneState(zone({ state: "frozen" }), NOW), {
    word: { key: "zones.stateWord.other", values: { state: "frozen" } },
    color: "ochre",
  })
})

test("zoneState counts a freeze in days, hours and minutes", () => {
  const time = (ms: number) => {
    const word = zoneState(frozenAgo(ms), NOW).word
    assert.ok(typeof word !== "string")
    return word.values.time
  }
  assert.equal(time(5 * 60_000), "5 minutes")
  assert.equal(time(1000), "1 minute")
  assert.equal(time(23 * HOUR_MS), "23 hours")
  assert.equal(time(HOUR_MS), "1 hour")
  assert.equal(time(DAY_MS), "1 day")
  assert.equal(time(5 * DAY_MS + 3 * HOUR_MS), "5 days")
})

test("zoneState of a zone that is off and frozen adds the freeze to the word", () => {
  assert.deepEqual(zoneState(frozenAgo(2 * DAY_MS, { serving: "off" }), NOW), {
    word: { key: "zones.alsoFrozen.off", values: { time: "2 days" } },
    color: null,
  })
  const frozen = (serving: ZoneRow["serving"]) => zoneState(frozenAgo(2 * DAY_MS, { serving }), NOW)
  assert.deepEqual(frozen("stopped"), {
    word: { key: "zones.alsoFrozen.stopped", values: { time: "2 days" } },
    color: "crimson",
  })
  assert.deepEqual(frozen("at_files"), {
    word: { key: "zones.alsoFrozen.atFiles", values: { time: "2 days" } },
    color: "crimson",
  })
  assert.deepEqual(frozen("unsettled"), {
    word: { key: "zones.alsoFrozen.unsettled", values: { time: "2 days" } },
    color: "ochre",
  })
})

test("zoneRows sorts by name whatever its case, and names a kind that a newer server sends", () => {
  const rows = zoneRows(
    [
      zone({ id: "a", name: "Home.arpa." }),
      zone({ id: "b", name: "corp.example.", kind: "secondary" as ZoneRow["kind"] }),
    ],
    NOW,
  )
  assert.deepEqual(
    rows.map((row) => row.name),
    ["corp.example", "Home.arpa"],
  )
  assert.deepEqual(rows[0]?.kind, { key: "zones.kindWord.other", values: { kind: "secondary" } })
})

test("splitRecord makes the owner relative to an apex without its final dot too", () => {
  assert.equal(splitRecord("home.arpa. 300 IN NS ns.home.arpa.", "home.arpa").owner, "@")
  assert.equal(splitRecord("www.home.arpa. 300 IN A 192.168.1.10", "home.arpa").owner, "www")
  assert.equal(splitRecord("WWW.Home.Arpa. 300 IN A 192.168.1.10", "home.arpa.").owner, "WWW")
})

test("a freeze of 23 hours has no line and one of 25 hours has the line of a forgotten freeze", () => {
  assert.equal(forgottenFreeze(frozenAgo(23 * HOUR_MS), NOW), false)
  assert.equal(forgottenFreeze(frozenAgo(25 * HOUR_MS), NOW), true)
  assert.equal(forgottenFreeze(frozenAgo(25 * HOUR_MS, { serving: "off" }), NOW), true)
  assert.equal(forgottenFreeze(zone({ state: "dynamic" }), NOW), false)
  const rows = zoneRows([frozenAgo(23 * HOUR_MS), frozenAgo(25 * HOUR_MS, { id: "b", name: "z.test." })], NOW)
  assert.equal(rows[0]?.forgottenFreeze, null)
  assert.deepEqual(rows[1]?.forgottenFreeze, { key: "zones.forgottenFreeze", values: {} })
})

test("zoneRows sorts by name and drops the final dot", () => {
  const rows = zoneRows(
    [
      zone({ id: "a", name: "old.lan." }),
      zone({ id: "b", name: "home.arpa." }),
      zone({ id: "c", name: "corp.example." }),
    ],
    NOW,
  )
  assert.deepEqual(
    rows.map((row) => row.name),
    ["corp.example", "home.arpa", "old.lan"],
  )
  assert.deepEqual(
    rows.map((row) => row.id),
    ["c", "b", "a"],
  )
})

test("zoneRows gives the kind, the records, the serial and the reason", () => {
  const rows = zoneRows(
    [
      zone({ name: "a.test.", records: 14, serial: 2026102103 }),
      zone({ name: "b.test.", records: 9, records_off: 1, serial: 12, serving: "off", reason: "turned off" }),
      zone({ name: "c.test.", kind: "stub", state: "static" }),
      zone({ name: "d.test.", records_off: 0, records: 3 }),
      zone({ name: "e.test.", kind: "other" as ZoneRow["kind"] }),
    ],
    NOW,
  )
  assert.deepEqual(rows[0]?.kind, { key: "zones.kindWord.primary", values: {} })
  assert.equal(rows[0]?.records, 14)
  assert.equal(rows[0]?.serial, 2026102103)
  assert.equal(rows[0]?.reason, null)
  assert.deepEqual(rows[1]?.records, { key: "zones.recordsOff", values: { records: 9, off: 1 } })
  assert.equal(rows[1]?.reason, "turned off")
  assert.deepEqual(rows[2]?.kind, { key: "zones.kindWord.stub", values: {} })
  assert.equal(rows[2]?.records, null)
  assert.equal(rows[2]?.serial, null)
  assert.equal(rows[3]?.records, 3)
  assert.deepEqual(rows[4]?.kind, { key: "zones.kindWord.other", values: { kind: "other" } })
})

test("idFromName of home.arpa, with a final dot and with capitals", () => {
  assert.equal(idFromName("home.arpa"), "home-arpa")
  assert.equal(idFromName("home.arpa."), "home-arpa")
  assert.equal(idFromName("Home.ARPA"), "home-arpa")
})

test("idFromName drops characters that an id refuses", () => {
  assert.equal(idFromName("my_home!.arpa"), "myhome-arpa")
  assert.equal(idFromName("-home.arpa-"), "home-arpa")
  assert.equal(idFromName("bücher.test"), "bcher-test")
})

test("idFromName of a name with no character that an id takes is empty", () => {
  assert.equal(idFromName("___"), "")
  assert.equal(idFromName("..."), "")
  assert.equal(idFromName(""), "")
})

test("idFromName stops at 40 characters and leaves no hyphen at the end", () => {
  assert.equal(idFromName("a".repeat(60)), "a".repeat(40))
  assert.equal(idFromName(`${"a".repeat(39)}.bbbb`), "a".repeat(39))
})

test("needsAddresses for an empty name server", () => {
  assert.equal(needsAddresses("home.arpa", ""), true)
  assert.equal(needsAddresses("home.arpa", "  "), true)
  assert.equal(needsAddresses("home.arpa", "."), true)
})

test("needsAddresses for a name server inside the zone, with and without a final dot", () => {
  assert.equal(needsAddresses("home.arpa", "ns.home.arpa"), true)
  assert.equal(needsAddresses("home.arpa.", "ns.home.arpa."), true)
  assert.equal(needsAddresses("home.arpa.", "ns.home.arpa"), true)
  assert.equal(needsAddresses("home.arpa", "home.arpa."), true)
  assert.equal(needsAddresses("Home.Arpa", "NS.home.arpa"), true)
})

test("needsAddresses for a name server outside the zone", () => {
  assert.equal(needsAddresses("home.arpa", "myhome.arpa"), false)
  assert.equal(needsAddresses("home.arpa", "ns.example.com."), false)
  assert.equal(needsAddresses("", "ns.example.com"), false)
})

test("splitRecord of the apex, of a name in the zone and of a name outside it", () => {
  assert.deepEqual(splitRecord("home.arpa. 300 IN NS ns.home.arpa.", "home.arpa."), {
    owner: "@",
    ttl: "300",
    type: "NS",
    data: "ns.home.arpa.",
  })
  assert.deepEqual(splitRecord("www.home.arpa. 300 IN A 192.168.1.10", "home.arpa."), {
    owner: "www",
    ttl: "300",
    type: "A",
    data: "192.168.1.10",
  })
  assert.equal(splitRecord("a.b.home.arpa. 300 IN A 192.168.1.10", "home.arpa.").owner, "a.b")
  assert.equal(splitRecord("www.other.test. 300 IN A 192.168.1.10", "home.arpa.").owner, "www.other.test.")
  assert.equal(splitRecord("www.myhome.arpa. 300 IN A 192.168.1.10", "home.arpa.").owner, "www.myhome.arpa.")
})

test("splitRecord keeps the data of an SOA line as it is", () => {
  const parts = splitRecord(
    "home.arpa. 3600 IN SOA ns.home.arpa. hostmaster.home.arpa. 2026102103 7200 900 1209600 3600",
    "home.arpa.",
  )
  assert.equal(parts.type, "SOA")
  assert.equal(parts.data, "ns.home.arpa. hostmaster.home.arpa. 2026102103 7200 900 1209600 3600")
})

test("splitRecord keeps the quotes and the spaces of a TXT line", () => {
  const parts = splitRecord('txt.home.arpa. 60 IN TXT "v=spf1  a mx" "two  parts"', "home.arpa.")
  assert.equal(parts.owner, "txt")
  assert.equal(parts.data, '"v=spf1  a mx" "two  parts"')
})

test("splitRecord of a generic line of RFC 3597", () => {
  const parts = splitRecord("x.home.arpa. 300 IN TYPE65280 \\# 4 0a000001", "home.arpa.")
  assert.equal(parts.type, "TYPE65280")
  assert.equal(parts.data, "\\# 4 0a000001")
})

test("splitRecord keeps a class other than IN in the type", () => {
  const parts = splitRecord('version.bind. 0 CH TXT "tadoru"', "home.arpa.")
  assert.equal(parts.type, "CH TXT")
  assert.equal(parts.data, '"tadoru"')
})

test("splitRecord of a line with fewer than five fields gives the whole line as data", () => {
  assert.deepEqual(splitRecord("www.home.arpa. 300 IN A", "home.arpa."), {
    owner: "",
    ttl: "",
    type: "",
    data: "www.home.arpa. 300 IN A",
  })
  assert.equal(splitRecord("", "home.arpa.").data, "")
})

// A new record of the draft can have no TTL, and shows its whole name.
test("splitRecord reads a line with no TTL, and keeps the whole name with no apex", () => {
  assert.deepEqual(splitRecord('home.arpa. IN TXT "a  b"', "home.arpa."), {
    owner: "@",
    ttl: "",
    type: "TXT",
    data: '"a  b"',
  })
  assert.deepEqual(splitRecord("www.home.arpa.home.arpa. CH TXT x", null), {
    owner: "www.home.arpa.home.arpa.",
    ttl: "",
    type: "CH TXT",
    data: "x",
  })
  assert.equal(splitRecord("www.home.arpa. 300 IN A 192.168.1.10", null).owner, "www.home.arpa.")
})

// Each part of a record line takes its label, in the order of the line
// (03-design-system.md, "Words").
test("labeledParts gives the label and the value of each part in line order, with no empty part", () => {
  const full = splitRecord("www.home.arpa. 300 IN MX 10 mx.home.arpa.", "home.arpa.")
  assert.deepEqual(labeledParts(full), [
    { key: "zones.owner", value: "www" },
    { key: "zones.ttl", value: "300" },
    { key: "zones.type", value: "MX" },
    { key: "zones.data", value: "10 mx.home.arpa." },
  ])
  assert.deepEqual(labeledParts(splitRecord("www.home.arpa. IN A 192.168.1.10", "home.arpa.")), [
    { key: "zones.owner", value: "www" },
    { key: "zones.type", value: "A" },
    { key: "zones.data", value: "192.168.1.10" },
  ])
  assert.deepEqual(labeledParts({ owner: "www", ttl: "600", type: "A", data: "" }), [
    { key: "zones.owner", value: "www" },
    { key: "zones.ttl", value: "600" },
    { key: "zones.type", value: "A" },
  ])
  assert.deepEqual(labeledParts(splitRecord("broken", "home.arpa.")), [{ key: "zones.data", value: "broken" }])
})

test("canChangeZone is for an operator and an admin on a primary zone that is not frozen", () => {
  assert.equal(canChangeZone(zone(), "viewer"), false)
  assert.equal(canChangeZone(zone(), "operator"), true)
  assert.equal(canChangeZone(zone(), "admin"), true)
  assert.equal(canChangeZone(zone({ kind: "stub" }), "admin"), false)
  assert.equal(canChangeZone(zone({ state: "frozen" }), "admin"), false)
})

test("a row keeps its kind and state for the menu", () => {
  const [stub] = zoneRows([zone({ kind: "stub", state: "static" })], NOW)
  assert.deepEqual([stub?.rawKind, stub?.rawState], ["stub", "static"])
})

test("the menu of a row follows the role, the kind and the freeze", () => {
  const plain = { kind: "primary", state: "dynamic" } as const
  const frozen = { kind: "primary", state: "frozen" } as const
  const stub = { kind: "stub", state: "static" } as const
  assert.equal(rowMenu(plain, "operator"), "remove")
  assert.equal(rowMenu(plain, "admin"), "remove")
  assert.equal(rowMenu(plain, "viewer"), "none")
  assert.equal(rowMenu(plain, null), "none")
  assert.equal(rowMenu(stub, "admin"), "none")
  assert.equal(rowMenu(frozen, "admin"), "thawFirst")
  assert.equal(rowMenu(frozen, "viewer"), "none")
})

test("zoneMenu offers turn, freeze, replace and remove to a writer on a static primary zone", () => {
  const on = { kind: "primary", state: "static", enabled: true } as const
  const off = { ...on, enabled: false } as const
  assert.deepEqual(zoneMenu(on, "operator"), ["turnOff", "freeze", "replace", "remove"])
  assert.deepEqual(zoneMenu(off, "admin"), ["turnOn", "freeze", "replace", "remove"])
})

test("zoneMenu gives the line to replace on the server for a dynamic zone, on or off", () => {
  const on = { kind: "primary", state: "dynamic", enabled: true } as const
  assert.deepEqual(zoneMenu(on, "operator"), ["turnOff", "freeze", "updatesOnServer", "remove"])
  assert.deepEqual(zoneMenu({ ...on, enabled: false }, "admin"), ["turnOn", "freeze", "updatesOnServer", "remove"])
})

test("zoneMenu of a frozen zone offers thaw and the line to thaw first", () => {
  const frozen = { kind: "primary", state: "frozen", enabled: true } as const
  assert.deepEqual(zoneMenu(frozen, "operator"), ["thaw", "thawFirst"])
})

test("zoneMenu is empty for a viewer, no role and a stub", () => {
  const live = { kind: "primary", state: "static", enabled: true } as const
  assert.deepEqual(zoneMenu(live, "viewer"), [])
  assert.deepEqual(zoneMenu(live, null), [])
  assert.deepEqual(zoneMenu({ kind: "stub", state: "static", enabled: true }, "admin"), [])
  assert.deepEqual(zoneMenu({ kind: "stub", state: "frozen", enabled: true }, "admin"), [])
})

test("insideZone takes the apex and the names below it, on a label boundary", () => {
  assert.equal(insideZone("corp.example", "corp.example"), true)
  assert.equal(insideZone("dc1.corp.example", "corp.example"), true)
  assert.equal(insideZone("a.b.corp.example", "corp.example"), true)
  assert.equal(insideZone("mycorp.example", "corp.example"), false)
  assert.equal(insideZone("corp.example.org", "corp.example"), false)
  assert.equal(insideZone("dc1", "corp.example"), false)
})

test("insideZone ignores final dots, case and spaces, and an empty name or apex gives false", () => {
  assert.equal(insideZone("DC1.Corp.Example.", "corp.example"), true)
  assert.equal(insideZone(" dc1.corp.example ", "corp.example."), true)
  assert.equal(insideZone("", "corp.example"), false)
  assert.equal(insideZone("dc1.corp.example", ""), false)
})

test("oneLabel suggests the name inside the zone for a name of one label", () => {
  assert.equal(oneLabel("dc1", "corp.example"), "dc1.corp.example")
  assert.equal(oneLabel(" dc1 ", "corp.example."), "dc1.corp.example")
})

test("oneLabel gives null for every other name", () => {
  assert.equal(oneLabel("dc1.", "corp.example"), null)
  assert.equal(oneLabel("dc1.corp.example", "corp.example"), null)
  assert.equal(oneLabel("dc1", ""), null)
  assert.equal(oneLabel("", "corp.example"), null)
})

test("oneLabel gives null for the apex itself and for a label that is no host name label", () => {
  assert.equal(oneLabel("lan", "lan"), null)
  assert.equal(oneLabel("LAN", "lan."), null)
  assert.equal(oneLabel("dc1", "lan"), "dc1.lan")
  assert.equal(oneLabel("@", "corp.example"), null)
  assert.equal(oneLabel("dc_1", "corp.example"), null)
  assert.equal(oneLabel("dc-1", "corp.example"), "dc-1.corp.example")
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

test("turnOnToEdit holds for a writer on a primary zone that is off, and nowhere else", () => {
  assert.equal(turnOnToEdit(zone({ enabled: false }), "operator"), true)
  assert.equal(turnOnToEdit(zone(), "operator"), false)
  assert.equal(turnOnToEdit(zone({ enabled: false }), "viewer"), false)
  assert.equal(turnOnToEdit(zone({ enabled: false }), null), false)
  assert.equal(turnOnToEdit(zone({ enabled: false, state: "frozen" }), "admin"), false)
  assert.equal(turnOnToEdit(zone({ enabled: false, kind: "stub", state: "static" }), "admin"), false)
})

test("recordMenu offers edit, a turn and remove, and no edit for a record that is off", () => {
  const on = { record: "www.home.arpa. 300 IN A 192.168.1.10", off: false }
  assert.deepEqual(recordMenu(on, "home.arpa."), ["edit", "turnOff", "remove"])
  assert.deepEqual(recordMenu({ ...on, off: true }, "home.arpa."), ["turnOn", "remove"])
})

test("recordMenu offers nothing for the SOA, an ANAME, the types of a signer and a line that does not read", () => {
  const lines = [
    "home.arpa. 3600 IN SOA ns.home.arpa. hostmaster.home.arpa. 1 3600 900 1209600 300",
    "home.arpa. 300 IN ANAME lb.example.net.",
    "home.arpa. 300 IN rrsig A 13 2 300 20261101000000 20261001000000 1 home.arpa. AAAA",
    "home.arpa. 300 IN NSEC www.home.arpa. A NS SOA",
    "home.arpa. 300 IN DNSKEY 257 3 13 AAAA",
    "home.arpa. 300 IN NSEC3 1 0 0 - AAAA A",
    "home.arpa. 0 IN NSEC3PARAM 1 0 0 -",
    "broken",
  ]
  for (const record of lines) assert.deepEqual(recordMenu({ record, off: false }, "home.arpa."), [], record)
})

test("draftWaits gives the reason why changes wait: the role, a freeze, or a zone that is off", () => {
  assert.equal(draftWaits(zone({ state: "frozen" }), "admin", 2), "frozen")
  assert.equal(draftWaits(zone({ enabled: false }), "admin", 1), "off")
  assert.equal(draftWaits(zone({ enabled: false, state: "frozen" }), "operator", 1), "frozen")
  assert.equal(draftWaits(zone(), "viewer", 1), "role")
  assert.equal(draftWaits(zone(), null, 1), "role")
  assert.equal(draftWaits(zone(), "admin", 1), null)
  assert.equal(draftWaits(zone({ state: "frozen" }), "admin", 0), null)
})

test("draftWaits gives its own reason for a zone that is not primary", () => {
  assert.equal(draftWaits(zone({ kind: "secondary" } as unknown as Partial<ZoneRow>), "admin", 1), "kind")
  assert.equal(draftWaits(zone({ kind: "stub", state: "static" }), "admin", 1), "kind")
})

// A class other than IN comes before the type, as in "CH TXT". The type keeps
// its description.
test("lineTypeInfoKey describes the type of a line, also after a class other than IN", () => {
  assert.equal(
    lineTypeInfoKey(splitRecord("mail.home.arpa. 300 IN MX 10 mx.home.arpa.", "home.arpa").type),
    "queries.path.typeInfo.MX",
  )
  const chaos = splitRecord('version.bind. 0 CH TXT "tadoru"', "home.arpa").type
  assert.equal(chaos, "CH TXT")
  assert.equal(lineTypeInfoKey(chaos), "queries.path.typeInfo.TXT")
  assert.equal(lineTypeInfoKey("TYPE65534"), null)
  assert.equal(lineTypeInfoKey(""), null)
})
