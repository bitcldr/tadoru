import assert from "node:assert/strict"
import { test } from "node:test"

import { dataView, durationText, mailboxText, nameText } from "../../../../features/zones/records/data-fields.ts"

const APEX = "example.com."

test("durationText gives the largest units, in the short form", () => {
  assert.equal(durationText(900, "en"), "15m")
  assert.equal(durationText(3600, "en"), "1h")
  assert.equal(durationText(604_800, "en"), "1w")
  assert.equal(durationText(86_400, "en"), "1d")
  assert.equal(durationText(5400, "en"), "1h 30m")
  assert.equal(durationText(1_209_661, "en"), "2w 1m 1s")
  assert.equal(durationText(45, "en"), "45s")
})

test("durationText gives nothing for zero or a number that is not a whole count", () => {
  assert.equal(durationText(0, "en"), null)
  assert.equal(durationText(-5, "en"), null)
  assert.equal(durationText(Number.NaN, "en"), null)
  assert.equal(durationText(1.5, "en"), null)
})

test("nameText drops the final dot, but not of the root or an escaped dot", () => {
  assert.equal(nameText("dns.example.net."), "dns.example.net")
  assert.equal(nameText("relative"), "relative")
  assert.equal(nameText("."), ".")
  assert.equal(nameText("odd\\."), "odd\\.")
  assert.equal(nameText("odd\\\\."), "odd\\\\")
})

test("mailboxText turns the first plain dot into @", () => {
  assert.equal(mailboxText("hostmaster.example.com."), "hostmaster@example.com")
  assert.equal(mailboxText("john\\.doe.example.com."), "john.doe@example.com")
  assert.equal(mailboxText("j\\064x.example.com."), "j@x@example.com")
  assert.equal(mailboxText("root."), "root")
})

test("mailboxText reads each escape, so an escaped backslash does not escape the dot", () => {
  assert.equal(mailboxText("a\\\\.b.example."), "a\\@b.example")
  assert.equal(mailboxText("a\\001.b.example."), "a\\001@b.example")
})

test("mailboxText keeps the root and a name with an empty first label", () => {
  assert.equal(mailboxText("."), ".")
  assert.equal(mailboxText("..example."), "..example")
  assert.equal(mailboxText("\\..example."), ".@example")
})

test("a name without its final dot is under the apex, as the server reads it", () => {
  assert.deepEqual(dataView("MX", "10 mail", APEX), {
    kind: "fields",
    fields: [
      { label: "zones.fields.preference", value: "10" },
      { label: "zones.fields.mailServer", value: "mail.example.com" },
    ],
  })
  assert.deepEqual(dataView("CNAME", "@", APEX), { kind: "plain", value: "example.com" })
})

test("an SOA gives its seven fields, each time with its seconds", () => {
  const view = dataView("SOA", "ns1.example.net. hostmaster.example.com. 2026110101 900 300 604800 3600", APEX)
  assert.deepEqual(view, {
    kind: "fields",
    fields: [
      { label: "zones.soa.primary", value: "ns1.example.net" },
      { label: "zones.soa.responsible", value: "hostmaster@example.com" },
      { label: "zones.serial", value: "2026110101" },
      { label: "zones.soa.refresh", value: "900", seconds: 900 },
      { label: "zones.soa.retry", value: "300", seconds: 300 },
      { label: "zones.soa.expire", value: "604800", seconds: 604_800 },
      { label: "zones.soa.minimum", value: "3600", seconds: 3600 },
    ],
  })
})

test("an NS gives the name server, an MX and an SRV their parts", () => {
  assert.deepEqual(dataView("NS", "dns.example.net.", APEX), {
    kind: "fields",
    fields: [{ label: "zones.fields.nameServer", value: "dns.example.net" }],
  })
  assert.deepEqual(dataView("MX", "10 mail.example.com.", APEX), {
    kind: "fields",
    fields: [
      { label: "zones.fields.preference", value: "10" },
      { label: "zones.fields.mailServer", value: "mail.example.com" },
    ],
  })
  assert.deepEqual(dataView("SRV", "0 5 5060 sip.example.com.", APEX), {
    kind: "fields",
    fields: [
      { label: "zones.fields.priority", value: "0" },
      { label: "zones.fields.weight", value: "5" },
      { label: "zones.fields.port", value: "5060" },
      { label: "zones.fields.target", value: "sip.example.com" },
    ],
  })
})

test("a CAA and an HINFO give their strings with the quotes read", () => {
  assert.deepEqual(dataView("CAA", '0 issue "ca.example.net"', APEX), {
    kind: "fields",
    fields: [
      { label: "zones.fields.flags", value: "0" },
      { label: "zones.fields.tag", value: "issue" },
      { label: "zones.fields.value", value: "ca.example.net" },
    ],
  })
  assert.deepEqual(dataView("HINFO", '"PC" "Linux 6"', APEX), {
    kind: "fields",
    fields: [
      { label: "zones.fields.hardware", value: "PC" },
      { label: "zones.fields.system", value: "Linux 6" },
    ],
  })
})

test("a name type shows its name with no label", () => {
  assert.deepEqual(dataView("CNAME", "www.example.com.", APEX), { kind: "plain", value: "www.example.com" })
  assert.deepEqual(dataView("PTR", "printer.home.arpa.", APEX), { kind: "plain", value: "printer.home.arpa" })
})

test("a simple type keeps its data as the server wrote it", () => {
  assert.deepEqual(dataView("A", "192.168.1.2", APEX), { kind: "plain", value: "192.168.1.2" })
  assert.deepEqual(dataView("TXT", '"v=spf1 -all"', APEX), { kind: "plain", value: '"v=spf1 -all"' })
})

test("data that does not fit its type shows as the server wrote it", () => {
  const plain = (type: string, data: string) =>
    assert.deepEqual(dataView(type, data, APEX), { kind: "plain", value: data })
  plain("SOA", "ns1.example.net. hostmaster.example.com. 1 2 3 4")
  plain("SOA", "ns1.example.net. hostmaster.example.com. 1 2 3 4 1h")
  plain("MX", "ten mail.example.com.")
  plain("MX", "\\# 4 0a000001")
  plain("SRV", "0 5 mail.example.com.")
  plain("NS", '"quoted."')
  plain("CAA", "0 issue")
  plain("HINFO", '"open')
  plain("CNAME", "a. b.")
  plain("HINFO", "\\# 0")
  plain("CAA", "\\# 0")
})
