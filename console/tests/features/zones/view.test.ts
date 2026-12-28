import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import { DAY_MS, HOUR_MS } from "../../../lib/hours.ts"
import {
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
  kindWord,
  hasTransfers,
  panelStep,
  transfersTab,
  readsRecords,
  zoneRows,
  zoneState,
  zoneTab,
  zoneTabs,
} from "../../../features/zones/view.ts"
import { ADMIN, NONE, OPERATOR, VIEWER, ZONE_OWNER, ZONE_WRITER } from "../../helpers.ts"

const NOW = Date.UTC(2026, 9, 21, 12, 0, 0)
const NOW_S = NOW / 1000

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

const frozenAgo = (ms: number, parts: Partial<ZoneRow> = {}) =>
  zone({ state: "frozen", frozen_since: NOW_S - ms / 1000, ...parts })

test("a row is signed only where the server says so", () => {
  const signed = (row: ZoneRow) => zoneRows([row], NOW)[0]?.signed
  assert.equal(signed(zone({ signed: true })), true)
  assert.equal(signed(zone({ signed: false, serving: "off" })), false)
  // The primary of a secondary zone signs it, and this server serves the signatures.
  assert.equal(signed(zone({ kind: "secondary", signed: true })), true)
  // An older server does not send the field.
  assert.equal(signed({ ...zone(), signed: undefined } as unknown as ZoneRow), false)
})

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
      zone({ id: "b", name: "corp.example.", kind: "mirror" as ZoneRow["kind"] }),
    ],
    NOW,
  )
  assert.deepEqual(
    rows.map((row) => row.name),
    ["corp.example", "Home.arpa"],
  )
  assert.deepEqual(rows[0]?.kind, { key: "zones.kindWord.other", values: { kind: "mirror" } })
})

test("a zone that copies its records names its kind and its copy", () => {
  const word = (more: Partial<ZoneRow>) => zoneState(zone({ kind: "secondary", state: "static", ...more }), NOW)
  assert.deepEqual(word({}), { word: { key: "zones.stateWord.copy", values: {} }, color: "pine" })
  assert.deepEqual(word({ kind: "secondary_catalog" }).word.key, "zones.stateWord.copy")
  assert.deepEqual(word({ serving: "unloaded" }), {
    word: { key: "zones.stateWord.unloaded", values: {} },
    color: "ochre",
  })
  assert.deepEqual(word({ serving: "expired" }), {
    word: { key: "zones.stateWord.expired", values: {} },
    color: "crimson",
  })
  assert.equal(kindWord("secondary").key, "zones.kindWord.secondary")
  assert.equal(kindWord("secondary_catalog").key, "zones.kindWord.secondaryCatalog")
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

test("a row keeps its kind and state for the menu", () => {
  const [stub] = zoneRows([zone({ kind: "stub", state: "static" })], NOW)
  assert.deepEqual([stub?.rawKind, stub?.rawState], ["stub", "static"])
})

test("the menu of a row follows the rights, the kind and the freeze", () => {
  const plain = { kind: "primary", state: "dynamic" } as const
  const frozen = { kind: "primary", state: "frozen" } as const
  const stub = { kind: "stub", state: "static" } as const
  assert.equal(rowMenu(plain, OPERATOR), "remove")
  assert.equal(rowMenu(plain, ADMIN), "remove")
  assert.equal(rowMenu(plain, VIEWER), "none")
  assert.equal(rowMenu(plain, NONE), "none")
  assert.equal(rowMenu(stub, ADMIN), "none")
  assert.equal(rowMenu(frozen, ADMIN), "thawFirst")
  assert.equal(rowMenu(frozen, VIEWER), "none")
})

test("zoneMenu offers turn, freeze, import, replace, change of kind and remove to a writer on a static primary zone", () => {
  const on = { kind: "primary", state: "static", enabled: true } as const
  const off = { ...on, enabled: false } as const
  assert.deepEqual(zoneMenu(on, OPERATOR), ["turnOff", "freeze", "importRecords", "replace", "convert", "remove"])
  assert.deepEqual(zoneMenu(on, ADMIN), ["turnOff", "freeze", "importRecords", "replace", "convert", "remove"])
  // A zone that is off refuses a change of its records, so it has no import. It can change its kind.
  assert.deepEqual(zoneMenu(off, ADMIN), ["turnOn", "freeze", "replace", "convert", "remove"])
})

test("zoneMenu gives the line to replace on the server for a dynamic zone, on or off", () => {
  const on = { kind: "primary", state: "dynamic", enabled: true } as const
  // The import goes through the journal, so a zone that takes updates has it.
  assert.deepEqual(zoneMenu(on, OPERATOR), [
    "turnOff",
    "freeze",
    "importRecords",
    "updatesOnServer",
    "convert",
    "remove",
  ])
  assert.deepEqual(zoneMenu({ ...on, enabled: false }, ADMIN), [
    "turnOn",
    "freeze",
    "updatesOnServer",
    "convert",
    "remove",
  ])
})

test("zoneMenu of a frozen zone offers thaw and the line to thaw first", () => {
  const frozen = { kind: "primary", state: "frozen", enabled: true } as const
  assert.deepEqual(zoneMenu(frozen, OPERATOR), ["thaw", "thawFirst"])
})

// A stop clears the freeze of the zone that the server shows, so the menu cannot offer the thaw.
test("zoneMenu of a stopped primary zone offers no thaw, even where its files are frozen", () => {
  const stopped = { kind: "primary", state: "static", serving: "stopped", enabled: true } as const
  const items: string[] = zoneMenu(stopped, ADMIN)
  assert.deepEqual(
    items.filter((item) => item.startsWith("thaw")),
    [],
  )
  assert.equal(items.includes("freeze"), true)
})

test("a right on one zone gives its records and its state, and no turn, no change of kind and no line for them", () => {
  const live = { kind: "primary", state: "static", enabled: true } as const
  const frozen = { ...live, state: "frozen" } as const
  assert.deepEqual(zoneMenu(live, ZONE_WRITER), ["freeze", "importRecords", "replace"])
  assert.deepEqual(zoneMenu({ ...live, state: "dynamic" }, ZONE_WRITER), ["freeze", "importRecords", "updatesOnServer"])
  assert.deepEqual(zoneMenu({ ...live, enabled: false }, ZONE_WRITER), ["freeze", "replace"])
  assert.deepEqual(zoneMenu(frozen, ZONE_WRITER), ["thaw"])
  assert.deepEqual(zoneMenu({ kind: "secondary", state: "static", enabled: true }, ZONE_WRITER), [])
  assert.deepEqual(zoneMenu({ ...STUB, kind: "stub", state: "static", enabled: true }, ZONE_WRITER), [])
  assert.equal(rowMenu(live, ZONE_WRITER), "none")
  assert.equal(rowMenu(frozen, ZONE_WRITER), "none")
  // "Remove" on the one zone adds the removal alone.
  assert.deepEqual(zoneMenu(live, ZONE_OWNER), ["freeze", "importRecords", "replace", "remove"])
  assert.deepEqual(zoneMenu(frozen, ZONE_OWNER), ["thaw", "thawFirst"])
  assert.equal(rowMenu(live, ZONE_OWNER), "remove")
  assert.equal(rowMenu(frozen, ZONE_OWNER), "thawFirst")
})

test("zoneMenu is empty for a viewer, no account, a stub with no source and a kind it does not know", () => {
  const live = { kind: "primary", state: "static", enabled: true } as const
  assert.deepEqual(zoneMenu(live, VIEWER), [])
  assert.deepEqual(zoneMenu(live, NONE), [])
  assert.deepEqual(zoneMenu({ kind: "stub", state: "static", enabled: true }, ADMIN), [])
  assert.deepEqual(zoneMenu({ kind: "local_root", state: "static", enabled: true }, ADMIN), [])
  assert.deepEqual(zoneMenu({ ...STUB, kind: "stub", state: "static", enabled: true }, VIEWER), [])
})

const STUB = {
  stub: { source: "learned", servers: [], dnssec: "validate", rebind_protection: true },
} as const satisfies Partial<ZoneRow>

test("zoneMenu of a stub, learned or static, on or off, offers the change of kind alone", () => {
  assert.deepEqual(zoneMenu({ ...STUB, kind: "stub", state: "static", enabled: true }, OPERATOR), ["convert"])
  assert.deepEqual(zoneMenu({ ...STUB, kind: "stub", state: "frozen", enabled: false }, ADMIN), ["convert"])
  const listed = { stub: { ...STUB.stub, source: "static" } } as const
  assert.deepEqual(zoneMenu({ ...listed, kind: "stub", state: "static", enabled: true }, ADMIN), ["convert"])
})

test("the menus of a secondary: the turn, the change of kind and the removal", () => {
  const copy = { kind: "secondary", state: "static", enabled: true } as const
  for (const rights of [OPERATOR, ADMIN]) {
    assert.deepEqual(zoneMenu(copy, rights), ["turnOff", "convert", "remove"])
    assert.deepEqual(zoneMenu({ ...copy, enabled: false }, rights), ["turnOn", "convert", "remove"])
    assert.equal(rowMenu(copy, rights), "remove")
  }
  assert.deepEqual(zoneMenu(copy, VIEWER), [])
  assert.equal(rowMenu(copy, VIEWER), "none")
})

test("the menus of a member that a catalog made: the turn, and a line in place of the removal", () => {
  const member = { kind: "secondary", state: "static", enabled: true, made_by: "catalog" } as const
  for (const rights of [OPERATOR, ADMIN]) {
    assert.deepEqual(zoneMenu(member, rights), ["turnOff", "removeAtPrimary"])
    assert.deepEqual(zoneMenu({ ...member, enabled: false }, rights), ["turnOn", "removeAtPrimary"])
    assert.equal(rowMenu(member, rights), "removeAtPrimary")
  }
  assert.deepEqual(zoneMenu(member, VIEWER), [])
  assert.equal(rowMenu(member, VIEWER), "none")
  assert.deepEqual(
    zoneRows([zone(member), zone({ kind: "secondary" })], NOW).map(({ madeBy }) => madeBy),
    ["catalog", undefined],
  )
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

test("turnOnToEdit holds for a writer on a primary zone that is off, and nowhere else", () => {
  assert.equal(turnOnToEdit(zone({ enabled: false }), OPERATOR), true)
  assert.equal(turnOnToEdit(zone(), OPERATOR), false)
  assert.equal(turnOnToEdit(zone({ enabled: false }), VIEWER), false)
  assert.equal(turnOnToEdit(zone({ enabled: false }), NONE), false)
  // The turn is a change of the settings, which a right on the one zone does not give.
  assert.equal(turnOnToEdit(zone({ enabled: false }), ZONE_WRITER), false)
  assert.equal(turnOnToEdit(zone({ enabled: false, state: "frozen" }), ADMIN), false)
  assert.equal(turnOnToEdit(zone({ enabled: false, kind: "stub", state: "static" }), ADMIN), false)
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

test("draftWaits gives the reason why changes wait: the right, a freeze, or a zone that is off", () => {
  assert.equal(draftWaits(zone({ state: "frozen" }), ADMIN, 2), "frozen")
  assert.equal(draftWaits(zone({ enabled: false }), ADMIN, 1), "off")
  assert.equal(draftWaits(zone({ enabled: false, state: "frozen" }), OPERATOR, 1), "frozen")
  assert.equal(draftWaits(zone(), VIEWER, 1), "role")
  assert.equal(draftWaits(zone(), NONE, 1), "role")
  assert.equal(draftWaits(zone(), ADMIN, 1), null)
  assert.equal(draftWaits(zone({ state: "frozen" }), ADMIN, 0), null)
})

test("draftWaits gives its own reason for a zone that is not primary", () => {
  assert.equal(draftWaits(zone({ kind: "secondary" } as unknown as Partial<ZoneRow>), ADMIN, 1), "kind")
  assert.equal(draftWaits(zone({ kind: "stub", state: "static" }), ADMIN, 1), "kind")
})

// A catalog zone of this server, which lists zones of this server and whose records the server
// builds. The server reads its state as static, which does not show.
const CATALOG = { kind: "catalog", state: "static", enabled: true } as const satisfies Partial<ZoneRow>

test("a catalog zone has its kind word and the gray state of its build, and a serving state first", () => {
  const [row] = zoneRows([zone({ ...CATALOG, catalog: { members: [] } })], NOW)
  assert.deepEqual(row?.kind, { key: "zones.kindWord.catalog", values: {} })
  assert.deepEqual(row?.state, { word: { key: "zones.stateWord.catalog", values: {} }, color: null })
  assert.deepEqual(zoneState(zone({ ...CATALOG, serving: "off" }), NOW), {
    word: { key: "zones.stateWord.off", values: {} },
    color: null,
  })
  assert.equal(zoneState(zone({ ...CATALOG, serving: "stopped" }), NOW).color, "crimson")
})

test("the menus of both kinds of catalog: a turn and the removal for a writer, nothing for a viewer", () => {
  for (const kind of ["catalog", "secondary_catalog"] as const) {
    const catalog = { ...CATALOG, kind }
    for (const rights of [OPERATOR, ADMIN]) {
      assert.deepEqual(zoneMenu(zone(catalog), rights), ["turnOff", "remove"], kind)
      assert.deepEqual(zoneMenu(zone({ ...catalog, enabled: false }), rights), ["turnOn", "remove"], kind)
      assert.equal(rowMenu(zone(catalog), rights), "remove", kind)
    }
    assert.deepEqual(zoneMenu(zone(catalog), VIEWER), [], kind)
    assert.equal(rowMenu(zone(catalog), VIEWER), "none", kind)
  }
})

test("a catalog zone that is off never says to turn it on to change its records, and its changes wait for its kind", () => {
  assert.equal(turnOnToEdit(zone({ ...CATALOG, enabled: false }), ADMIN), false)
  assert.equal(turnOnToEdit(zone({ enabled: false }), ADMIN), true)
  assert.equal(draftWaits(zone(CATALOG), ADMIN, 1), "kind")
})

test("panelStep: no ?panel= does nothing, and a word that the console does not know goes at once", () => {
  const read = { zone: zone(), problem: null, reading: false }
  assert.equal(panelStep(undefined, read, "ready"), "none")
  assert.equal(panelStep("records", read, "ready"), "drop")
  assert.equal(panelStep("records", { zone: null, problem: null, reading: true }, "loading"), "drop")
})

test("panelStep waits while the zone or the OpenAPI document reads", () => {
  assert.equal(panelStep("transfers", { zone: null, problem: null, reading: true }, "ready"), "wait")
  assert.equal(panelStep("transfers", { zone: null, problem: null, reading: false }, "ready"), "wait")
  assert.equal(panelStep("transfers", { zone: zone(), problem: null, reading: false }, "loading"), "wait")
})

test("panelStep shows the panel of a primary and of a catalog zone", () => {
  assert.equal(panelStep("transfers", { zone: zone(), problem: null, reading: false }, "ready"), "show")
  assert.equal(
    panelStep("transfers", { zone: zone({ kind: "catalog" }), problem: null, reading: true }, "ready"),
    "show",
  )
})

const problem = (status: number): Problem => ({ type: "/problems/x", title: "x", status })

test("panelStep drops the key for a zone that is gone and for a first read that failed", () => {
  for (const status of [404, 400]) {
    assert.equal(panelStep("transfers", { zone: null, problem: problem(status), reading: false }, "ready"), "drop")
    // A zone that is gone has no panel, also while it reads again.
    assert.equal(panelStep("transfers", { zone: zone(), problem: problem(status), reading: true }, "ready"), "drop")
  }
  assert.equal(panelStep("transfers", { zone: null, problem: problem(503), reading: false }, "ready"), "drop")
  // A first read that failed and reads again waits for its answer.
  assert.equal(panelStep("transfers", { zone: null, problem: problem(503), reading: true }, "ready"), "wait")
  // A later read that failed keeps the zone, so the panel still shows.
  assert.equal(panelStep("transfers", { zone: zone(), problem: problem(503), reading: false }, "ready"), "show")
})

test("panelStep drops the key where the page shows no transfers panel", () => {
  const member = zone({ kind: "secondary", made_by: "cat" })
  for (const shown of [zone({ kind: "stub" }), zone({ kind: "local_root" }), member]) {
    assert.equal(panelStep("transfers", { zone: shown, problem: null, reading: false }, "ready"), "drop")
    assert.equal(panelStep("transfers", { zone: shown, problem: null, reading: false }, "loading"), "drop")
  }
  assert.equal(panelStep("transfers", { zone: zone(), problem: null, reading: false }, "error"), "drop")
})

test("a secondary zone and a secondary catalog have the transfers panel, and a member of a catalog has none", () => {
  for (const kind of ["primary", "catalog", "secondary", "secondary_catalog"] as const) {
    assert.equal(hasTransfers(zone({ kind })), true, kind)
    assert.equal(panelStep("transfers", { zone: zone({ kind }), problem: null, reading: false }, "ready"), "show")
  }
  for (const kind of ["stub", "local_root"] as const) assert.equal(hasTransfers(zone({ kind })), false, kind)
  assert.equal(hasTransfers(zone({ kind: "secondary", made_by: "cat" })), false)
})

// The local root: a copy of the root zone that the walk of the resolver reads in place of the root
// servers. The server gives `state` static, which says nothing of the copy, so its word comes from
// `local_root`.
const localRoot = (parts: Partial<ZoneRow> = {}) =>
  zone({ id: "root", name: ".", kind: "local_root", state: "static", ...parts })

test("a local root has its kind word, and the name of the root zone", () => {
  const [row] = zoneRows([localRoot({ local_root: { in_use: true } })], NOW)
  assert.deepEqual(row?.kind, { key: "zones.kindWord.localRoot", values: {} })
  assert.equal(row?.name, ".")
})

test("zoneState of a local root says whether the walk reads its copy, never the state of the server", () => {
  assert.deepEqual(zoneState(localRoot({ local_root: { in_use: true } }), NOW), {
    word: { key: "zones.localRoot.inUse", values: {} },
    color: "pine",
  })
  assert.deepEqual(zoneState(localRoot({ local_root: { in_use: false, reason: "withdrawn" } }), NOW), {
    word: { key: "zones.localRoot.withdrawn", values: {} },
    color: "ochre",
  })
  assert.deepEqual(zoneState(localRoot({ local_root: { in_use: false } }), NOW), {
    word: { key: "zones.localRoot.notInUse", values: {} },
    color: "ochre",
  })
  // A read with no `local_root` says nothing of the copy either.
  assert.equal(zoneState(localRoot(), NOW).word.key, "zones.localRoot.notInUse")
})

test("zoneState of a local root: a choice of the configuration is gray, and a fault or a moment after a change is ochre", () => {
  const colors = Object.fromEntries(
    (
      ["forwarding", "not-validating", "pending", "unloaded", "expired", "withdrawn", "no-anchor", "clock"] as const
    ).map((reason) => [reason, zoneState(localRoot({ local_root: { in_use: false, reason } }), NOW).color]),
  )
  assert.deepEqual(colors, {
    forwarding: null,
    "not-validating": null,
    pending: "ochre",
    unloaded: "ochre",
    expired: "ochre",
    withdrawn: "ochre",
    "no-anchor": "ochre",
    clock: "ochre",
  })
})

test("zoneState of a local root that is off is Off, and a reason of a newer server shows its word", () => {
  const off = localRoot({ enabled: false, serving: "off", local_root: { in_use: false, reason: "off" } })
  assert.deepEqual(zoneState(off, NOW), { word: { key: "zones.stateWord.off", values: {} }, color: null })
  const later = { in_use: false, reason: "paused" } as unknown as ZoneRow["local_root"]
  assert.deepEqual(zoneState(localRoot({ local_root: later }), NOW), {
    word: { key: "zones.stateWord.other", values: { state: "paused" } },
    color: "ochre",
  })
})

test("each reason of the server why a local root is not in use has a word of the console", () => {
  const document = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
    components: { schemas: { LocalRootReason: { enum: string[] } } }
  }
  const reasons = document.components.schemas.LocalRootReason.enum
  assert.ok(reasons.length >= 9, `the document gave only ${reasons.length} reasons`)
  for (const reason of reasons) {
    const local_root = { in_use: false, reason } as ZoneRow["local_root"]
    assert.notEqual(zoneState(localRoot({ local_root }), NOW).word.key, "zones.stateWord.other", reason)
  }
})

test("a local root has no menu, on its row or on its page, for every account", () => {
  for (const rights of [ADMIN, OPERATOR, VIEWER, NONE]) {
    assert.equal(rowMenu({ kind: "local_root", state: "static" }, rights), "none")
    assert.deepEqual(zoneMenu(localRoot(), rights), [])
    assert.deepEqual(zoneMenu(localRoot({ enabled: false }), rights), [])
  }
})

test("readsRecords is false for a stub and a local root, whose records no route reads", () => {
  assert.equal(readsRecords("primary"), true)
  assert.equal(readsRecords("catalog"), true)
  assert.equal(readsRecords("secondary"), true)
  assert.equal(readsRecords("stub"), false)
  assert.equal(readsRecords("local_root"), false)
})

test("a local root takes no change of records and shows no transfers panel", () => {
  assert.equal(turnOnToEdit(localRoot({ enabled: false }), ADMIN), false)
  assert.equal(draftWaits(localRoot(), ADMIN, 1), "kind")
  assert.equal(panelStep("transfers", { zone: localRoot(), problem: null, reading: false }, "ready"), "drop")
})

test("a primary zone opens on its records, a catalog zone on its members, and another kind has no tab", () => {
  assert.deepEqual(zoneTabs({ kind: "primary" }), ["records", "settings"])
  assert.deepEqual(zoneTabs({ kind: "catalog" }), ["members", "records"])
  assert.deepEqual(zoneTabs({ kind: "secondary_catalog" }), ["members", "records"])
  for (const kind of ["secondary", "stub", "local_root"] as const) assert.deepEqual(zoneTabs({ kind }), [])
})

test("the tab of the address opens, and a word that no tab has opens the first one", () => {
  assert.equal(zoneTab(zoneTabs({ kind: "primary" }), "settings"), "settings")
  assert.equal(zoneTab(zoneTabs({ kind: "primary" }), undefined), "records")
  assert.equal(zoneTab(zoneTabs({ kind: "catalog" }), "settings"), "members")
})

test("the transfers panel is in the settings of a primary zone, and in the first tab of a catalog zone", () => {
  assert.equal(transfersTab("primary"), "settings")
  assert.equal(transfersTab("catalog"), undefined)
})
