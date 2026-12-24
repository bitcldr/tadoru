import assert from "node:assert/strict"
import type { NewZoneKind, RevisionWarning } from "../../../lib/api/zones.ts"
import { test } from "node:test"

import {
  addBody,
  addEdited,
  badMaxMembers,
  type AddDraft,
  MAX_SERVERS,
  withMoreServers,
  withoutServer,
  withServerRow,
  missingAddress,
  serverRowOf,
  serversBody,
  EMPTY_ADD,
  keepPending,
  pendingAfterSend,
  lines,
  sentFor,
  startPending,
  withId,
  withKind,
  withName,
  zoneCheckWarnings,
  zoneWarnings,
  type ZonePending,
} from "../../../features/zones/add.ts"

// The kind of a stub, typed by the alias of the API.
const STUB: NewZoneKind = "stub"

test("the id follows the name until the user edits it", () => {
  const typed = withName(EMPTY_ADD, "Home.arpa.")
  assert.equal(typed.id, "home-arpa")
  const edited = withId(typed, "house")
  assert.equal(withName(edited, "other.arpa").id, "house")
  assert.equal(withName(edited, "other.arpa").name, "other.arpa")
})

test("lines trims each line and drops the empty ones", () => {
  assert.deepEqual(lines(" 192.168.1.2 \n\n  fd00::2\n  "), ["192.168.1.2", "fd00::2"])
})

test("the body leaves out an empty name server and an empty list", () => {
  const draft = withName(EMPTY_ADD, " home.arpa ")
  assert.deepEqual(addBody(draft), { name: "home.arpa", id: "home-arpa" })
})

test("the body carries the trimmed addresses where the dialog asks for them", () => {
  const draft = { ...withName(EMPTY_ADD, "home.arpa"), nameServer: " ns.home.arpa ", addresses: " 192.168.1.2\n\n" }
  assert.deepEqual(addBody(draft), {
    name: "home.arpa",
    id: "home-arpa",
    name_server: "ns.home.arpa",
    addresses: ["192.168.1.2"],
  })
})

test("the body drops addresses when the name server is outside the zone", () => {
  const draft = { ...withName(EMPTY_ADD, "home.arpa"), nameServer: "ns.example.com", addresses: "192.168.1.2" }
  assert.deepEqual(addBody(draft), { name: "home.arpa", id: "home-arpa", name_server: "ns.example.com" })
})

test("a primary sends the serial scheme that the user chose, and the default sends none", () => {
  const draft = withName(EMPTY_ADD, "home.arpa")
  assert.equal(draft.serial, "default")
  assert.equal("serial" in addBody(draft), false)
  for (const serial of ["increment", "unixtime", "date"] as const) {
    assert.deepEqual(addBody({ ...draft, serial }), { name: "home.arpa", id: "home-arpa", serial })
  }
})

test("a stub sends no serial scheme, also one that the user chose as a primary", () => {
  const stub: AddDraft = { ...withName(EMPTY_ADD, "corp.example"), kind: STUB, serial: "date" }
  assert.equal("serial" in addBody(stub), false)
  assert.equal("serial" in addBody({ ...stub, source: "listed" }), false)
})

test("a change of the serial scheme gives a new key, and the same scheme keeps it", () => {
  const draft = withName(EMPTY_ADD, "home.arpa")
  const first = sentFor(new Map(), "add", "", addBody(draft))
  const pending = startPending(new Map(), "add", "", first)
  assert.equal(sentFor(pending, "add", "", addBody(draft)).key, first.key)
  const dated = sentFor(pending, "add", "", addBody({ ...draft, serial: "date" }))
  assert.notEqual(dated.key, first.key)
  const again = startPending(pending, "add", "", dated)
  assert.equal(sentFor(again, "add", "", addBody({ ...draft, serial: "date" })).key, dated.key)
})

test("a learned stub sends its kind and its primaries, and nothing of a primary", () => {
  const draft = {
    ...withName(EMPTY_ADD, "corp.example"),
    kind: STUB,
    primaries: " 10.0.0.53\n\n10.0.0.54:5353 ",
    nameServer: "ns.corp.example",
    addresses: "10.0.0.1",
  }
  assert.deepEqual(addBody(draft), {
    name: "corp.example",
    id: "corp-example",
    kind: "stub",
    primaries: ["10.0.0.53", "10.0.0.54:5353"],
  })
})

test("a stub with no primary sends an empty list, so the server refuses it", () => {
  const draft = { ...withName(EMPTY_ADD, "corp.example"), kind: STUB }
  assert.deepEqual(addBody(draft).primaries, [])
})

test("a primary keeps no kind and hides the primaries that were typed", () => {
  const draft = { ...withName(EMPTY_ADD, "home.arpa"), primaries: "10.0.0.53" }
  assert.deepEqual(addBody(draft), { name: "home.arpa", id: "home-arpa" })
})

test("the text of the hidden fields stays when the kind changes back", () => {
  const typed = { ...withName(EMPTY_ADD, "home.arpa"), nameServer: "ns.home.arpa", addresses: "192.168.1.2" }
  const back = { ...typed, kind: STUB, primaries: "10.0.0.53" }
  assert.equal(addBody({ ...back, kind: "primary" }).name_server, "ns.home.arpa")
  assert.deepEqual(addBody({ ...back, kind: "primary" }).addresses, ["192.168.1.2"])
})

test("a change of kind gives a new key", () => {
  const primary = withName(EMPTY_ADD, "home.arpa")
  const first = sentFor(new Map(), "add", "", addBody(primary))
  const pending = startPending(new Map(), "add", "", first)
  assert.equal(sentFor(pending, "add", "", addBody(primary)).key, first.key)
  assert.notEqual(sentFor(pending, "add", "", addBody({ ...primary, kind: "stub" })).key, first.key)
})

test("the same body of the same zone and action keeps its key, and a new body gets a new one", () => {
  let pending: ZonePending = new Map()
  const first = sentFor(pending, "remove", "home-arpa", "tag1")
  pending = keepPending(pending, "remove", "home-arpa", first, { kind: "unknown", problem: PROBLEM })
  assert.equal(sentFor(pending, "remove", "home-arpa", "tag1").key, first.key)
  assert.notEqual(sentFor(pending, "remove", "home-arpa", "tag2").key, first.key)
  assert.notEqual(sentFor(pending, "remove", "other", "tag1").key, first.key)
  assert.notEqual(sentFor(pending, "add", "home-arpa", "tag1").key, first.key)
})

test("a known outcome drops the pending key", () => {
  let pending: ZonePending = new Map()
  const first = sentFor(pending, "add", "", { name: "a" })
  pending = keepPending(pending, "add", "", first, { kind: "unknown", problem: PROBLEM })
  pending = keepPending(pending, "add", "", first, { kind: "saved", answer: {} })
  assert.notEqual(sentFor(pending, "add", "", { name: "a" }).key, first.key)
})

test("a second send while the first is in flight keeps the key", () => {
  const first = sentFor(new Map(), "add", "", { name: "a" })
  const flying = startPending(new Map(), "add", "", first)
  assert.equal(sentFor(flying, "add", "", { name: "a" }).key, first.key)
})

const PROBLEM = { type: "about:blank", title: "x", status: 0 }

test("turn off and turn on of one zone keep separate keys", () => {
  const off = sentFor(new Map(), "turnOff", "home-arpa", { enabled: false })
  const pending = startPending(new Map(), "turnOff", "home-arpa", off)
  assert.equal(sentFor(pending, "turnOff", "home-arpa", { enabled: false }).key, off.key)
  assert.notEqual(sentFor(pending, "turnOn", "home-arpa", { enabled: true }).key, off.key)
})

test("a new tag after an unknown outcome gives a new key for the same page action", () => {
  const first = sentFor(new Map(), "turnOff", "home-arpa", { enabled: false, tag: '"1"' })
  const pending = startPending(new Map(), "turnOff", "home-arpa", first)
  assert.equal(sentFor(pending, "turnOff", "home-arpa", { enabled: false, tag: '"1"' }).key, first.key)
  assert.notEqual(sentFor(pending, "turnOff", "home-arpa", { enabled: false, tag: '"2"' }).key, first.key)
})

test("a thaw keeps its key for the same checkbox and takes a new one for the other", () => {
  const first = sentFor(new Map(), "thaw", "home-arpa", { serialBump: false })
  const pending = startPending(new Map(), "thaw", "home-arpa", first)
  assert.equal(sentFor(pending, "thaw", "home-arpa", { serialBump: false }).key, first.key)
  assert.notEqual(sentFor(pending, "thaw", "home-arpa", { serialBump: true }).key, first.key)
})

const CORP: AddDraft = { ...withName(EMPTY_ADD, "corp.example"), kind: STUB, source: "listed" as const }

test("a static stub sends its servers alone, and keeps the primaries out", () => {
  const draft = {
    ...CORP,
    primaries: "10.0.0.53",
    servers: [{ name: " dc1.corp.example ", addresses: " 10.0.0.53\n\n10.0.0.54 " }],
  }
  assert.deepEqual(addBody(draft), {
    name: "corp.example",
    id: "corp-example",
    kind: "stub",
    servers: [{ name: "dc1.corp.example", addresses: ["10.0.0.53", "10.0.0.54"] }],
  })
})

test("a learned stub keeps the listed servers out of the body", () => {
  const draft = { ...CORP, source: "learned" as const, primaries: "10.0.0.53" }
  const body = addBody({ ...draft, servers: [{ name: "dc1.corp.example", addresses: "10.0.0.1" }] })
  assert.deepEqual(body.primaries, ["10.0.0.53"])
  assert.equal(body.servers, undefined)
})

test("serversBody drops an empty row and the addresses of a server outside the zone", () => {
  const rows = [
    { name: "dc1.corp.example", addresses: "10.0.0.53" },
    { name: "   ", addresses: "10.0.0.1" },
    { name: "ns.elsewhere.example.", addresses: "10.0.0.2" },
  ]
  assert.deepEqual(serversBody(rows, "corp.example"), [
    { name: "dc1.corp.example", addresses: ["10.0.0.53"] },
    { name: "ns.elsewhere.example." },
  ])
})

test("serversBody sends a name of one label as typed", () => {
  assert.deepEqual(serversBody([{ name: "dc1", addresses: "10.0.0.1" }], "corp.example"), [{ name: "dc1" }])
})

test("missingAddress gives the first server inside the zone with no address", () => {
  const rows = [
    { name: "ns.elsewhere.example", addresses: "" },
    { name: "dc1.corp.example", addresses: "10.0.0.53" },
    { name: "dc2.corp.example", addresses: "" },
  ]
  assert.equal(missingAddress(rows, "corp.example"), 2)
})

test("missingAddress gives null where each inside server has an address", () => {
  const rows = [
    { name: "dc1.corp.example", addresses: "10.0.0.53" },
    { name: "ns.elsewhere.example", addresses: "" },
    { name: "", addresses: "" },
    { name: "   ", addresses: "" },
  ]
  assert.equal(missingAddress(rows, "corp.example"), null)
})

test("missingAddress counts a row of spaces as no address", () => {
  assert.equal(missingAddress([{ name: "dc1.corp.example", addresses: " \n  " }], "corp.example"), 0)
})

test("the rows of the servers start with one, grow to eight and keep the last one", () => {
  let draft = CORP
  assert.equal(draft.servers.length, 1)
  assert.equal(withoutServer(draft.servers, 0).length, 1)
  for (let count = 0; count < 10; count += 1) draft = { ...draft, servers: withMoreServers(draft.servers) }
  assert.equal(draft.servers.length, MAX_SERVERS)
  draft = { ...draft, servers: withServerRow(draft.servers, 1, { name: "dc2.corp.example" }) }
  assert.equal(withoutServer(draft.servers, 0)[0]?.name, "dc2.corp.example")
  assert.equal(withoutServer(draft.servers, 0).length, MAX_SERVERS - 1)
})

test("a change of source gives a new key", () => {
  const learned = { ...CORP, source: "learned" as const }
  const first = sentFor(new Map(), "add", "", addBody(learned))
  const pending = startPending(new Map(), "add", "", first)
  assert.notEqual(sentFor(pending, "add", "", addBody(CORP)).key, first.key)
})

test("serversBody and missingAddress agree on an apex with capitals and a final dot", () => {
  const rows = [
    { name: "dc1.corp.example", addresses: "10.0.0.53" },
    { name: "dc2.corp.example", addresses: "" },
  ]
  assert.equal(missingAddress(rows, "Corp.Example."), 1)
  assert.deepEqual(serversBody(rows.slice(0, 1), "Corp.Example."), [
    { name: "dc1.corp.example", addresses: ["10.0.0.53"] },
  ])
})

test("a listed stub with all rows blank sends an empty list of servers", () => {
  const draft: AddDraft = {
    ...CORP,
    servers: [
      { name: "", addresses: "" },
      { name: "  ", addresses: "10.0.0.1" },
    ],
  }
  assert.deepEqual(addBody(draft).servers, [])
})

test("an empty Add form holds no change, and the flags of Name and Id alone are none", () => {
  assert.equal(addEdited(EMPTY_ADD), false)
  assert.equal(addEdited({ ...EMPTY_ADD, nameEdited: true, idEdited: true }), false)
})

test("each field of the Add form that the user sees counts as a change", () => {
  const file = new File(["$ORIGIN home.arpa.\n"], "home.arpa.zone")
  const changed: Partial<AddDraft>[] = [
    { kind: STUB },
    { name: "home.arpa" },
    { id: "home" },
    { nameServer: "ns.home.arpa" },
    { addresses: "192.168.1.2" },
    { primaries: "192.168.1.2" },
    { rootPrimaries: "192.0.32.132" },
    { source: "listed" },
    { records: "file" },
    { file },
    { serial: "date" },
    { zonemd: "off" },
    { pins: "pin" },
    { primaryKey: "xfr.corp.example" },
    { clientCertificate: true },
    { memberNames: "partner.example" },
    { maxMembers: "20" },
  ]
  for (const change of changed) assert.equal(addEdited({ ...EMPTY_ADD, ...change }), true, JSON.stringify(change))
  // A field the draft gains later must count too, or say why it does not.
  const seen = new Set([...changed.flatMap((change) => Object.keys(change)), "servers", "nameEdited", "idEdited"])
  assert.deepEqual(
    Object.keys(EMPTY_ADD).filter((key) => !seen.has(key)),
    [],
  )
})

test("a server row counts as a change, also an empty row that the user added", () => {
  assert.equal(
    addEdited({ ...EMPTY_ADD, servers: withServerRow(EMPTY_ADD.servers, 0, { name: "dc1.corp.example" }) }),
    true,
  )
  assert.equal(
    addEdited({ ...EMPTY_ADD, servers: withServerRow(EMPTY_ADD.servers, 0, { addresses: "10.0.0.1" }) }),
    true,
  )
  assert.equal(addEdited({ ...EMPTY_ADD, servers: withMoreServers(EMPTY_ADD.servers) }), true)
  assert.equal(addEdited({ ...EMPTY_ADD, servers: withoutServer(withMoreServers(EMPTY_ADD.servers), 1) }), false)
})

test("a change that the user takes back is no change", () => {
  // A name typed and then erased: Id followed it, so both are empty again.
  assert.equal(addEdited(withName(withName(EMPTY_ADD, "home.arpa"), "")), false)
  // An id typed and then erased. Id no longer follows Name, but the form
  // shows nothing new.
  assert.equal(addEdited(withId(withId(EMPTY_ADD, "home"), "")), false)
  // Stub, then Primary again.
  const stub: AddDraft = { ...EMPTY_ADD, kind: STUB }
  assert.equal(addEdited({ ...stub, kind: "primary" }), false)
  // "From a zone file", then the defaults again, with no file chosen.
  const fromFile: AddDraft = { ...EMPTY_ADD, records: "file" }
  assert.equal(addEdited({ ...fromFile, records: "defaults" }), false)
  // "Servers that you list", a server typed, then erased, then "Learned".
  const listed = {
    ...stub,
    source: "listed" as const,
    servers: withServerRow(stub.servers, 0, { name: "dc1.corp.example" }),
  }
  assert.equal(
    addEdited({
      ...listed,
      servers: withServerRow(listed.servers, 0, { name: "" }),
      kind: "primary",
      source: "learned",
    }),
    false,
  )
})

test("a kept choice with text in a hidden field is still a change", () => {
  const typed = withName(EMPTY_ADD, "home.arpa")
  assert.equal(addEdited({ ...typed, kind: STUB }), true)
  assert.equal(addEdited({ ...EMPTY_ADD, primaries: "192.168.1.2", kind: "primary" }), true)
})

test("an outcome after the drawer closed keeps no pending key, and an open drawer keeps an unknown one", () => {
  const sent = sentFor(new Map(), "add", "", { name: "a", text: "zone text" })
  const flying = startPending(new Map(), "add", "", sent)
  const unknown = { kind: "unknown", problem: PROBLEM } as const
  assert.equal(pendingAfterSend(flying, "add", "", sent, unknown, true).has("add:"), false)
  assert.equal(pendingAfterSend(flying, "add", "", sent, unknown, false).get("add:"), sent)
  // A closed drawer of one zone leaves the key of another zone alone.
  const both = startPending(flying, "replace", "home-arpa", sent)
  assert.equal(pendingAfterSend(both, "add", "", sent, unknown, true).has("replace:home-arpa"), true)
})

test("a catalog zone sends its name, its id and its kind alone, whatever the hidden fields hold", () => {
  const draft: AddDraft = {
    ...withName(EMPTY_ADD, " catalog.invalid "),
    kind: "catalog",
    nameServer: "ns.example.net",
    addresses: "192.0.2.1",
    primaries: "192.0.2.9",
    serial: "date",
  }
  assert.deepEqual(addBody(draft), { name: "catalog.invalid", id: "catalog-invalid", kind: "catalog" })
})

// A local root is a copy of the root zone for the resolver of this server. Its name is always ".",
// and it takes its sources alone: none for the built-in list, or 1 to 16 addresses.
const ROOT: NewZoneKind = "local_root"

test("a local root with no sources sends the root name, its id and its kind, and no primaries", () => {
  const draft: AddDraft = {
    ...withKind(withName(EMPTY_ADD, "home.arpa"), ROOT),
    nameServer: "ns.example.net",
    addresses: "192.0.2.1",
    primaries: "192.0.2.9",
    serial: "date",
    source: "listed",
    servers: [{ name: "dc1.home.arpa", addresses: "192.0.2.3" }],
    rootPrimaries: " \n  ",
  }
  // The typed name, the fields of a primary and a stub stay out, and an empty list never goes,
  // because the server refuses `primaries: []`.
  assert.deepEqual(addBody(draft), { name: ".", id: "root", kind: "local_root" })
})

test("a local root sends the sources that the user wrote, trimmed, in their order", () => {
  const draft: AddDraft = {
    ...withKind(EMPTY_ADD, ROOT),
    rootPrimaries: " 192.0.32.132\n\n[2620:0:2d0:202::132]:53 ",
  }
  assert.deepEqual(addBody(draft), {
    name: ".",
    id: "root",
    kind: "local_root",
    primaries: ["192.0.32.132", "[2620:0:2d0:202::132]:53"],
  })
})

test("the sources of a local root and the primaries of a stub stay apart", () => {
  const stub: AddDraft = { ...EMPTY_ADD, kind: STUB, primaries: "10.0.0.53" }
  assert.deepEqual(addBody(withKind(stub, ROOT)), { name: ".", id: "root", kind: "local_root" })
  const root: AddDraft = { ...withKind(EMPTY_ADD, ROOT), rootPrimaries: "192.0.32.132" }
  assert.deepEqual(addBody({ ...withName(withKind(root, STUB), "corp.example") }), {
    name: "corp.example",
    id: "corp-example",
    kind: "stub",
    primaries: [],
  })
})

test("a local root starts with the id root, and the id of the name comes back with another kind", () => {
  const typed = withName(EMPTY_ADD, "home.arpa")
  const root = withKind(typed, ROOT)
  assert.equal(root.id, "root")
  assert.equal(withKind(root, "primary").id, "home-arpa")
  assert.equal(withKind(withKind(EMPTY_ADD, ROOT), "catalog").id, "")
  // An id that the user typed stays through each change of kind.
  const edited = withId(typed, "copy")
  assert.equal(withKind(edited, ROOT).id, "copy")
  assert.equal(withKind(withKind(edited, ROOT), STUB).id, "copy")
})

test("a local root and back is no change, and typed sources are one", () => {
  assert.equal(addEdited(withKind(EMPTY_ADD, ROOT)), true)
  assert.equal(addEdited(withKind(withKind(EMPTY_ADD, ROOT), "primary")), false)
  // Sources typed under a local root, then another kind: the form keeps them, so a close asks.
  const typed: AddDraft = { ...withKind(EMPTY_ADD, ROOT), rootPrimaries: "192.0.32.132" }
  assert.equal(addEdited(withKind(typed, "primary")), true)
})

// A secondary is a copy of a zone of another server.
const SECONDARY: NewZoneKind = "secondary"

test("a secondary sends its primaries alone where the user set nothing else", () => {
  const draft: AddDraft = {
    ...withKind(withName(EMPTY_ADD, "corp.example"), SECONDARY),
    primaries: " 10.0.0.53\n\n[2001:db8::53]:5300 ",
    primaryKey: "  ",
    pins: " \n ",
    // The fields of a primary, a stub and a local root stay out.
    nameServer: "ns.corp.example",
    addresses: "192.0.2.1",
    serial: "date",
    source: "listed",
    servers: [{ name: "dc1.corp.example", addresses: "192.0.2.3" }],
    rootPrimaries: "192.0.32.132",
  }
  assert.deepEqual(addBody(draft), {
    name: "corp.example",
    id: "corp-example",
    kind: "secondary",
    primaries: ["10.0.0.53", "[2001:db8::53]:5300"],
  })
})

test("a secondary sends the shared key, the ZONEMD check, the pins and the client certificate that the user set", () => {
  const draft: AddDraft = {
    ...withKind(withName(EMPTY_ADD, "corp.example"), SECONDARY),
    primaries: "tls://ns1.corp.example (10.0.0.53)",
    primaryKey: " xfr.corp.example ",
    zonemd: "require",
    pins: "pin-one\n pin-two",
    clientCertificate: true,
  }
  assert.deepEqual(addBody(draft), {
    name: "corp.example",
    id: "corp-example",
    kind: "secondary",
    primaries: ["tls://ns1.corp.example (10.0.0.53)"],
    primary_key: "xfr.corp.example",
    zonemd: "require",
    primary_pins: ["pin-one", "pin-two"],
    primary_client_certificate: true,
  })
  // Another kind takes none of the four.
  assert.deepEqual(addBody({ ...draft, kind: "stub" }), {
    name: "corp.example",
    id: "corp-example",
    kind: "stub",
    primaries: ["tls://ns1.corp.example (10.0.0.53)"],
  })
})

test("a secondary with no primaries sends the empty list, which the server refuses under Primaries", () => {
  const draft = withKind(withName(EMPTY_ADD, "corp.example"), SECONDARY)
  assert.deepEqual(addBody(draft).primaries, [])
})

test("a secondary and back is no change", () => {
  assert.equal(addEdited(withKind(EMPTY_ADD, SECONDARY)), true)
  assert.equal(addEdited(withKind(withKind(EMPTY_ADD, SECONDARY), "primary")), false)
})

// A secondary catalog is a copy of a catalog zone of another server, and makes its members.
const CATALOG_COPY: NewZoneKind = "secondary_catalog"

test("a secondary catalog sends its member names as they are, and no most members where the field is empty", () => {
  const draft: AddDraft = {
    ...withKind(withName(EMPTY_ADD, "catalog.partner.example"), CATALOG_COPY),
    primaries: "192.0.2.53",
    memberNames: " partner.example \n\n. ",
    maxMembers: "  ",
  }
  const body = {
    name: "catalog.partner.example",
    id: "catalog-partner-example",
    kind: "secondary_catalog",
    primaries: ["192.0.2.53"],
    member_names: ["partner.example", "."],
  }
  assert.deepEqual(addBody(draft), body)
  assert.deepEqual(addBody({ ...draft, maxMembers: " 20 " }), { ...body, max_members: 20 })
  assert.deepEqual(addBody({ ...draft, clientCertificate: true, pins: "p" }), {
    ...body,
    primary_pins: ["p"],
    primary_client_certificate: true,
  })
  // The server refuses an empty list under its field.
  assert.deepEqual(addBody({ ...draft, memberNames: "" }).member_names, [])
  // A secondary takes neither of the two.
  const secondary = addBody({ ...draft, kind: SECONDARY, maxMembers: "20" })
  assert.equal("member_names" in secondary || "max_members" in secondary, false)
})

test("the most members need a whole number, which the server then checks, on a secondary catalog alone", () => {
  const bad = (maxMembers: string, kind: NewZoneKind = CATALOG_COPY) =>
    badMaxMembers({ ...EMPTY_ADD, kind, maxMembers })
  for (const text of ["ten", "1.5", "-1", "1e2", "0x10", "9999999999"]) assert.equal(bad(text), true, text)
  for (const text of ["", " ", "0", " 20 ", "201"]) assert.equal(bad(text), false, text)
  assert.equal(bad("ten", SECONDARY), false)
})

test("the warnings of an add are those of the file of its zone, and an unsigned catalog has the words of the console", () => {
  const file = "zones/cat/zone.toml"
  const warnings = [
    { file: "server.toml", code: "zone_reach_default", detail: "of the node" },
    { file: "zones/cat-2/zone.toml", code: "catalog_unsigned", detail: "of another zone" },
    { file, code: "catalog_unsigned", detail: "catalog cat takes its members over an unsigned transfer" },
    { file, code: "catalog_members_unsigned", detail: "x" },
    { file, code: "notify_wide", detail: "the words of the server" },
    { file, code: "notify_wide", detail: "A sentence." },
  ] as const
  assert.deepEqual(zoneWarnings("cat", warnings, ["192.0.2.53"]), [
    { key: "zones.addWarnings.catalogUnsigned", values: {} },
    { key: "zones.addWarnings.catalogMembersUnsigned", values: {} },
    { key: "zones.addWarnings.other", values: { detail: "the words of the server." } },
    { key: "zones.addWarnings.other", values: { detail: "A sentence." } },
  ])
  assert.deepEqual(zoneWarnings("cat", [], []), [])
})

test("a catalog with no shared key has no warning where each primary is encrypted", () => {
  const file = "zones/cat/zone.toml"
  const warnings = [
    { file, code: "catalog_unsigned", detail: "x" },
    { file, code: "catalog_members_unsigned", detail: "x" },
  ] as const
  const keys = (...primaries: string[]) => zoneWarnings("cat", warnings, primaries).map(({ key }) => key)
  const members = "zones.addWarnings.catalogMembersUnsigned"
  assert.deepEqual(keys("tls://ns1.example", "quic://192.0.2.53"), [members])
  assert.deepEqual(keys("tls://ns1.example", "192.0.2.53"), ["zones.addWarnings.catalogUnsigned", members])
  assert.deepEqual(keys(), ["zones.addWarnings.catalogUnsigned", members])
})

test("the review of a change of a zone has the warnings of the zone in words, and says that the list is cut", () => {
  const file = "zones/cat/zone.toml"
  const t = (key: string, values?: Record<string, unknown>) => `${key} ${JSON.stringify(values)}`
  const more = { file: "server.toml", code: "more", detail: "Fix the ones above first" } as const
  const own = { file, code: "catalog_unsigned", detail: "x" } as const
  const other = { file: "zones/cat-2/zone.toml", code: "notify_wide", detail: "of another zone" } as const
  assert.deepEqual(zoneCheckWarnings("cat", [own, more, other], ["192.0.2.53"], t), {
    words: ["zones.addWarnings.catalogUnsigned {}"],
    cut: true,
  })
  assert.deepEqual(zoneCheckWarnings("cat", [own, other], ["tls://ns1.example"], t), { words: [], cut: false })
  assert.deepEqual(zoneCheckWarnings("cat", undefined, [], t), { words: [], cut: false })
})

test("the check of a zone keeps each warning about the zone, whatever file the server names", () => {
  const t = (_: string, values?: Record<string, unknown>) => String(values?.["detail"])
  const detailOf = (file: string, code: RevisionWarning["code"], detail: string) => ({ file, code, detail })
  const warnings = [
    detailOf("node.toml", "transfer_no_encrypted_listener", "zone home has a transfer rule that needs TLS or QUIC"),
    detailOf("zones/home/records.zone", "transfer_aname", "zone home holds an ANAME, and no transfer carries it"),
    detailOf("server.toml", "transfer_whole_family", "zone home can be transferred by every address of IPv4"),
    detailOf("zones/home/records.zone", "transfer_oversized", "a record is too large"),
    detailOf("node.toml", "transfer_no_encrypted_listener", "zone home-2 has a transfer rule that needs TLS or QUIC"),
    detailOf("zones/home-2/records.zone", "transfer_aname", "zone home-2 holds an ANAME"),
    detailOf("node.toml", "exposure_private_range", "the node answers a private range"),
  ]
  assert.deepEqual(zoneCheckWarnings("home", warnings, [], t), {
    words: [
      "zone home has a transfer rule that needs TLS or QUIC.",
      "zone home holds an ANAME, and no transfer carries it.",
      "zone home can be transferred by every address of IPv4.",
      "a record is too large.",
    ],
    cut: false,
  })
  // The toast of an add keeps the warnings of zone.toml alone.
  assert.deepEqual(zoneWarnings("home", warnings, []), [])
})

test("serverRowOf finds the row of a server of the body, past the rows with no name", () => {
  const rows = ["a.example", " ", "b.example", "", "c.example"].map((name) => ({ name, addresses: "" }))
  assert.deepEqual(
    [0, 1, 2].map((at) => serverRowOf(rows, at)),
    [0, 2, 4],
  )
  assert.equal(serverRowOf(rows, 3), null)
})
