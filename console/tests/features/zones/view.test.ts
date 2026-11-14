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
  needsAddresses,
  oneLabel,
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

test("zoneRows shows the root zone as a dot, not as an empty name", () => {
  const rows = zoneRows([zone({ id: "root", name: "." })], NOW)
  assert.equal(rows[0]?.name, ".")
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

test("zoneMenu offers turn, freeze, import, replace and remove to a writer on a static primary zone", () => {
  const on = { kind: "primary", state: "static", enabled: true } as const
  const off = { ...on, enabled: false } as const
  assert.deepEqual(zoneMenu(on, "operator"), ["turnOff", "freeze", "importRecords", "replace", "remove"])
  assert.deepEqual(zoneMenu(on, "admin"), ["turnOff", "freeze", "importRecords", "replace", "remove"])
  // A zone that is off refuses a change of its records, so it has no import.
  assert.deepEqual(zoneMenu(off, "admin"), ["turnOn", "freeze", "replace", "remove"])
})

test("zoneMenu gives the line to replace on the server for a dynamic zone, on or off", () => {
  const on = { kind: "primary", state: "dynamic", enabled: true } as const
  // The import goes through the journal, so a zone that takes updates has it.
  assert.deepEqual(zoneMenu(on, "operator"), ["turnOff", "freeze", "importRecords", "updatesOnServer", "remove"])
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

test("recordMenu offers edit, a turn and remove, and for a record that is off no edit but Edit comment", () => {
  const on = { record: "www.home.arpa. 300 IN A 192.168.1.10", off: false }
  assert.deepEqual(recordMenu(on, "home.arpa."), ["edit", "turnOff", "remove"])
  assert.deepEqual(recordMenu({ ...on, off: true }, "home.arpa."), ["turnOn", "comment", "remove"])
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
