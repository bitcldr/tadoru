// The parts of a record line, which the Zones and the Cache pages show with a
// label on each part (03-design-system.md, "Words").
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  labeledParts,
  lineTypeInfoKey,
  relativeOwner,
  splitRecord,
  withoutFinalDot,
  zoneName,
} from "../../lib/record-line.ts"

test("splitRecord makes the owner relative to an apex without its final dot too", () => {
  assert.equal(splitRecord("home.arpa. 300 IN NS ns.home.arpa.", "home.arpa").owner, "@")
  assert.equal(splitRecord("www.home.arpa. 300 IN A 192.168.1.10", "home.arpa").owner, "www")
  assert.equal(splitRecord("WWW.Home.Arpa. 300 IN A 192.168.1.10", "home.arpa.").owner, "WWW")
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
    { key: "recordLine.owner", value: "www" },
    { key: "recordLine.ttl", value: "300" },
    { key: "recordLine.type", value: "MX" },
    { key: "recordLine.data", value: "10 mx.home.arpa." },
  ])
  assert.deepEqual(labeledParts(splitRecord("www.home.arpa. IN A 192.168.1.10", "home.arpa.")), [
    { key: "recordLine.owner", value: "www" },
    { key: "recordLine.type", value: "A" },
    { key: "recordLine.data", value: "192.168.1.10" },
  ])
  assert.deepEqual(labeledParts({ owner: "www", ttl: "600", type: "A", data: "" }), [
    { key: "recordLine.owner", value: "www" },
    { key: "recordLine.ttl", value: "600" },
    { key: "recordLine.type", value: "A" },
  ])
  assert.deepEqual(labeledParts(splitRecord("broken", "home.arpa.")), [{ key: "recordLine.data", value: "broken" }])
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

test("relativeOwner gives @ for the apex and the rest of a name in the zone", () => {
  assert.equal(relativeOwner("home.arpa.", "home.arpa."), "@")
  assert.equal(relativeOwner("ns.home.arpa.", "home.arpa"), "ns")
  assert.equal(relativeOwner("ns.example.com.", "home.arpa."), "ns.example.com.")
  assert.equal(withoutFinalDot("home.arpa."), "home.arpa")
  assert.equal(withoutFinalDot("home.arpa"), "home.arpa")
})

test("zoneName drops the final dot, and keeps the dot of the root zone", () => {
  assert.equal(zoneName("home.arpa."), "home.arpa")
  assert.equal(zoneName("home.arpa"), "home.arpa")
  assert.equal(zoneName("."), ".")
})

// The cache names no zone, so its lines keep the whole name. One entry can
// hold many lines, and the data of one can be long.
test("splitRecord of the lines of a cache entry, with no apex", () => {
  assert.deepEqual(splitRecord("example.com. 212 IN A 93.184.215.14", null), {
    owner: "example.com.",
    ttl: "212",
    type: "A",
    data: "93.184.215.14",
  })
  assert.deepEqual(splitRecord('version.bind. 0 CH TXT "tadoru"', null), {
    owner: "version.bind.",
    ttl: "0",
    type: "CH TXT",
    data: '"tadoru"',
  })
  const long = `"${"v".repeat(300)}" "two  parts"`
  assert.equal(splitRecord(`example.com. 60 IN TXT ${long}`, null).data, long)
  assert.deepEqual(
    labeledParts(
      splitRecord("example.com. 3600 IN SOA ns.example.com. host.example.com. 1 7200 900 1209600 300", null),
    ).map((part) => part.key),
    ["recordLine.owner", "recordLine.ttl", "recordLine.type", "recordLine.data"],
  )
})
