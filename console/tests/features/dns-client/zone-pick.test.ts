import assert from "node:assert/strict"
import { test } from "node:test"

import type { DnsClientMessage, DnsClientRecord } from "../../../lib/api/dns-client.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import {
  canAdd,
  pickedLines,
  pickErrors,
  picksOf,
  reasonOf,
  zoneChoices,
  zoneFor,
} from "../../../features/dns-client/zone-pick.ts"
import { readFixture, sessionOf } from "../../helpers.ts"

const record = (owner: string, type: string, data: string, more: Partial<DnsClientRecord> = {}): DnsClientRecord => ({
  owner,
  ttl: 300,
  class: "IN",
  type,
  data,
  zone_line: `${owner} 300 IN ${type} ${data}`,
  ...more,
})

function message(parts: Partial<DnsClientMessage> = {}): DnsClientMessage {
  return {
    id: 1,
    opcode: "QUERY",
    rcode: "NOERROR",
    flags: { qr: true, aa: true, tc: false, rd: true, ra: false, ad: false, cd: false },
    counts: { question: 1, answer: 0, authority: 0, additional: 0 },
    question: [{ name: "www.lab.test.", class: "IN", type: "A" }],
    answer: [],
    authority: [],
    additional: [],
    ...parts,
  }
}

const zone = (id: string, name: string, parts: Partial<ZoneRow> = {}): ZoneRow => ({
  id,
  name,
  kind: "primary",
  enabled: true,
  signed: false,
  state: "dynamic",
  ...parts,
})

const SOA = record("lab.test.", "SOA", "ns.lab.test. hostmaster.lab.test. 2 3600 900 1209600 300", {
  zone_line: undefined,
  not_addable: "soa",
})

test("the records of Answer start picked, and the records of the other sections do not", () => {
  const picks = picksOf(
    message({
      answer: [record("www.lab.test.", "A", "192.0.2.80"), record("www.lab.test.", "A", "192.0.2.81")],
      authority: [record("lab.test.", "NS", "ns.lab.test.")],
      additional: [record("ns.lab.test.", "A", "192.0.2.53")],
    }),
  )
  assert.deepEqual(
    picks.records.map((each) => [each.id, each.section]),
    [
      ["answer-0", "answer"],
      ["answer-1", "answer"],
      ["authority-0", "authority"],
      ["additional-0", "additional"],
    ],
  )
  assert.deepEqual(picks.start, ["answer-0", "answer-1"])
  assert.deepEqual(picks.records[2]?.parts, { owner: "lab.test.", ttl: "300", type: "NS", data: "ns.lab.test." })
})

test("a record with not_addable is not offered and gives its reason, and one with neither field shows nowhere", () => {
  const picks = picksOf(
    message({
      answer: [record("www.lab.test.", "A", "192.0.2.80")],
      authority: [SOA, record("x.lab.test.", "A", "192.0.2.1", { zone_line: null, not_addable: null })],
    }),
  )
  assert.deepEqual(
    picks.records.map((each) => each.id),
    ["answer-0"],
  )
  assert.deepEqual(picks.barred, [
    {
      id: "authority-0",
      parts: { owner: "lab.test.", ttl: "300", type: "SOA", data: SOA.data },
      reason: { key: "dnsClient.add.reason.soa", values: {} },
    },
  ])
})

test("each reason of the schema has its key, and a reason of a later server shows as it came", () => {
  const schema = readFixture().components?.schemas?.NotAddableReason as { enum?: string[] } | undefined
  const reasons = schema?.enum ?? []
  assert.ok(reasons.length >= 6)
  for (const reason of reasons)
    assert.deepEqual(reasonOf(reason), { key: `dnsClient.add.reason.${reason}`, values: {} })
  assert.deepEqual(reasonOf("glue"), { key: "dnsClient.add.reason.other", values: { reason: "glue" } })
})

test("Add to a zone shows only where a record has a zone line", () => {
  assert.equal(canAdd(message({ authority: [SOA] })), false)
  assert.equal(canAdd(message()), false)
  assert.equal(canAdd(message({ additional: [record("ns.lab.test.", "A", "192.0.2.53")] })), true)
})

test("the handed lines are the zone lines of the picked records, in the order of the message", () => {
  const picks = picksOf(
    message({
      answer: [record("www.lab.test.", "A", "192.0.2.80"), record("www.lab.test.", "A", "192.0.2.81")],
      additional: [record("ns.lab.test.", "A", "192.0.2.53", { zone_line: "ns.lab.test. 300 IN A 192.0.2.53" })],
    }),
  )
  assert.deepEqual(pickedLines(picks.records, new Set(["additional-0", "answer-1"])), [
    "www.lab.test. 300 IN A 192.0.2.81",
    "ns.lab.test. 300 IN A 192.0.2.53",
  ])
  assert.deepEqual(pickedLines(picks.records, new Set()), [])
})

test("the zones of the field are those that can take records for the role, by name", () => {
  const zones = [
    zone("lab", "lab.test."),
    zone("frozen", "frozen.test.", { state: "frozen" }),
    zone("off", "off.test.", { enabled: false }),
    zone("stub", "stub.test.", { kind: "stub", state: "static" }),
    zone("arpa", "home.arpa."),
  ]
  assert.deepEqual(
    zoneChoices(zones, sessionOf("operator")).map((each) => each.id),
    ["arpa", "lab"],
  )
  assert.deepEqual(zoneChoices(zones, sessionOf("viewer")), [])
  assert.deepEqual(zoneChoices(zones, null), [])
})

test("zoneFor picks the longest zone that holds every name, without case and final dot", () => {
  const zones = [zone("test", "test."), zone("lab", "Lab.Test."), zone("sub", "sub.lab.test")]
  assert.equal(zoneFor(["www.lab.test."], zones)?.id, "lab")
  assert.equal(zoneFor(["WWW.SUB.LAB.TEST", "a.sub.lab.test."], zones)?.id, "sub")
  assert.equal(zoneFor(["a.sub.lab.test.", "b.lab.test."], zones)?.id, "lab")
  assert.equal(zoneFor(["lab.test."], zones)?.id, "lab")
  assert.equal(zoneFor(["xlab.test."], zones)?.id, "test")
  assert.equal(zoneFor(["example.com."], zones), null)
  assert.equal(zoneFor([], zones), null)
  assert.equal(zoneFor(["example.com."], [zone("root", ".")])?.id, "root")
})

test("the drawer asks for at least one record and a zone", () => {
  assert.equal(pickErrors(2, "lab"), null)
  assert.deepEqual(pickErrors(0, "lab"), { records: { key: "dnsClient.add.pickOne", values: {} } })
  assert.deepEqual(pickErrors(1, null), { zone: { key: "dnsClient.add.pickZone", values: {} } })
})
