import assert from "node:assert/strict"
import { test } from "node:test"

import {
  emptyForm,
  type Entry,
  entryAfterSwitch,
  entryAfterType,
  entryOnOpen,
  formData,
  formEdited,
  formErrors,
  formOf,
  formWaits,
  hasForm,
  type RecordForm,
  type TlsaForm,
  withSplit,
} from "../../../../features/zones/records/record-forms.ts"
import type { Made } from "../../../../features/zones/records/certificate.ts"
import { editOfRow, sameData } from "../../../../features/zones/records/records-draft.ts"
import { strictIpv4 } from "../../../../features/zones/records/value-checks.ts"

const APEX = "home.arpa."

// The example data of each type, as "The types you can write" in
// manual/server/zones.md of the server gives it, with each name absolute, as the
// server writes it back.
const EXAMPLES: [string, string][] = [
  ["A", "192.168.1.10"],
  ["AAAA", "2001:db8::10"],
  ["CNAME", "nas.home.arpa."],
  ["DNAME", "home.arpa."],
  ["PTR", "nas.home.arpa."],
  ["NS", "ns.home.arpa."],
  ["MX", "10 mail.home.arpa."],
  ["TXT", '"v=spf1 -all"'],
  ["HINFO", '"ARM" "Linux"'],
  ["RP", "admin.home.arpa. info.home.arpa."],
  ["SRV", "0 5 5060 sip.home.arpa."],
  ["NAPTR", '100 10 "S" "SIP+D2U" "" _sip._udp.home.arpa.'],
  ["CAA", '0 issue "letsencrypt.org"'],
  ["URI", '10 1 "ftp://ftp1.example.com/public"'],
  ["DS", "12345 13 2 3E8A1F0B2C4D6E8F00112233445566778899AABBCCDDEEFF0011223344556677"],
  ["SSHFP", "4 2 9D3E11F6A0B1C2D3E4F5061728394A5B6C7D8E9FA0B1C2D3E4F506172839B2E1"],
  ["APL", "1:192.168.0.0/16 !1:192.168.1.0/24"],
  ["DHCID", "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="],
  // From manual/server/cli.md of the server, the record that tadoru zone tlsa prints.
  ["TLSA", "3 1 1 DD6D23ED338B24A325764C9639D762089DC276A9E83FEF2D74E9042BCADA9A77"],
  ["SVCB", "1 svc.example.com. alpn=h2 port=8443"],
]

test("the data of each example reads into the fields and back, byte for byte", () => {
  for (const [type, data] of EXAMPLES) {
    const form = formOf(type, data, APEX)
    assert.notEqual(form, null, type)
    if (form !== null) assert.equal(formData(form, APEX), data, type)
    if (form !== null) assert.deepEqual(formErrors(form), {}, type)
  }
})

test("a name in the data shows relative to the zone", () => {
  assert.deepEqual(formOf("MX", "10 mail.home.arpa.", APEX), { type: "MX", preference: "10", exchange: "mail" })
  assert.deepEqual(formOf("CNAME", "home.arpa.", APEX), { type: "CNAME", target: "@" })
  assert.deepEqual(formOf("NS", "ns.example.com.", APEX), { type: "NS", target: "ns.example.com." })
  assert.deepEqual(formOf("MX", "0 .", APEX), { type: "MX", preference: "0", exchange: "." })
})

test("a name in the fields with no final dot goes under the zone", () => {
  assert.equal(formData({ type: "CNAME", target: "nas" }, APEX), "nas.home.arpa.")
  assert.equal(formData({ type: "PTR", target: "@" }, APEX), "home.arpa.")
  assert.equal(formData({ type: "NS", target: " ns.example.com. " }, APEX), "ns.example.com.")
  assert.equal(formData({ type: "MX", preference: " 20 ", exchange: "mail" }, APEX), "20 mail.home.arpa.")
})

test("an AAAA address in the fields is written as the server writes it", () => {
  const data = (address: string) => formData({ type: "AAAA", address }, APEX)
  assert.equal(data(" 2001:DB8:0::10 "), "2001:db8::10")
  assert.equal(data("2001:0db8:0000:0000:0000:0000:0000:0010"), "2001:db8::10")
  // The longest run of zeros, the first of two runs of the same length, and
  // no "::" for one group of zero.
  assert.equal(data("2001:db8:0:0:1:0:0:0"), "2001:db8:0:0:1::")
  assert.equal(data("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1")
  assert.equal(data("2001:db8:0:1:1:1:1:1"), "2001:db8:0:1:1:1:1:1")
  assert.equal(data("0:0:0:0:0:0:0:1"), "::1")
  assert.equal(data("::"), "::")
  // An IPv4-mapped address keeps its last four bytes in dots.
  assert.equal(data("::FFFF:c000:0201"), "::ffff:192.0.2.1")
  assert.equal(data("::ffff:192.0.2.1"), "::ffff:192.0.2.1")
  // An IPv4 address inside an address that is not IPv4-mapped is written in hex.
  assert.equal(data("::192.0.2.1"), "::c000:201")
  assert.equal(data("::ffff:0:192.0.2.1"), "::ffff:0:c000:201")
  // An address that does not read stays as typed, and its field has the error.
  for (const typed of ["2001:db8::zz", "fe80::1%eth0", "2001:db8::/64"]) {
    assert.equal(data(typed), typed)
    assert.equal(formErrors({ type: "AAAA", address: typed }).address?.key, "zones.fields.ipv6Bad", typed)
  }
})

test("an AAAA record of the server opens in the fields and its edit adds no change", () => {
  for (const kept of ["2001:db8::10", "::ffff:192.0.2.1", "fe80::1:2"]) {
    const form = formOf("AAAA", kept, APEX)
    assert.deepEqual(form, { type: "AAAA", address: kept })
    if (form !== null) assert.equal(editOfRow(`www.home.arpa. 300 IN AAAA ${kept}`, formData(form, APEX)), null)
  }
  // An address typed in another form gives the line of the server.
  assert.deepEqual(
    editOfRow("www.home.arpa. 300 IN AAAA 2001:db8::10", formData({ type: "AAAA", address: "2001:DB8::11" }, APEX)),
    {
      kind: "edit",
      old: "www.home.arpa. 300 IN AAAA 2001:db8::10",
      line: "www.home.arpa. IN AAAA 2001:db8::11",
    },
  )
})

test("an empty field builds no name", () => {
  assert.equal(formData({ type: "CNAME", target: "" }, APEX), "")
  assert.equal(formData({ type: "MX", preference: "10", exchange: "" }, APEX), "10")
})

test("data that the fields cannot hold gives null", () => {
  assert.equal(formOf("A", "\\# 4 C0A8010A", APEX), null)
  assert.equal(formOf("A", "192.168.1.10 extra", APEX), null)
  assert.equal(formOf("A", "not-an-address", APEX), null)
  assert.equal(formOf("AAAA", "192.168.1.10", APEX), null)
  assert.equal(formOf("CNAME", '"nas.home.arpa."', APEX), null)
  assert.equal(formOf("CNAME", "", APEX), null)
  assert.equal(formOf("MX", "mail.home.arpa.", APEX), null)
  assert.equal(formOf("MX", "70000 mail.home.arpa.", APEX), null)
  assert.equal(formOf("SVCB", "1 . key65535", APEX), null)
})

test("a name with no final dot gives null, so the text keeps its rule", () => {
  assert.equal(formOf("CNAME", "mail.example.com", APEX), null)
  assert.equal(formOf("MX", "10 mail", APEX), null)
  assert.equal(formOf("NS", "@", APEX), null)
})

test("a name whose final dot or zone follows an escaping backslash gives null", () => {
  // a\\.home.arpa. is the label a\ in the zone, and a\.home.arpa. is the
  // label a.home under arpa.
  assert.deepEqual(formOf("CNAME", "a\\\\.home.arpa.", APEX), { type: "CNAME", target: "a\\\\" })
  assert.equal(formOf("CNAME", "a\\.home.arpa.", APEX), null)
  assert.equal(formOf("CNAME", "nas\\.", APEX), null)
  assert.deepEqual(formOf("CNAME", "first\\.last.home.arpa.", APEX), { type: "CNAME", target: "first\\.last" })
})

test("the round trip holds up to the case of names", () => {
  for (const [type, data] of [
    ["CNAME", "NAS.Home.Arpa."],
    ["MX", "10 Mail.HOME.arpa."],
    ["NS", "NS.Example.COM."],
  ] as const) {
    const form = formOf(type, data, APEX)
    assert.notEqual(form, null, data)
    if (form !== null) assert.ok(sameData(type, formData(form, APEX), data), data)
  }
})

test("the types with fields, and the empty form of each", () => {
  assert.deepEqual(
    [
      "A",
      "AAAA",
      "CNAME",
      "DNAME",
      "PTR",
      "NS",
      "MX",
      "TXT",
      "HINFO",
      "RP",
      "SRV",
      "NAPTR",
      "CAA",
      "URI",
      "DS",
      "APL",
      "DHCID",
      "TLSA",
      "SVCB",
      "HTTPS",
      "CDS",
    ].filter(hasForm),
    [
      "A",
      "AAAA",
      "CNAME",
      "DNAME",
      "PTR",
      "NS",
      "MX",
      "TXT",
      "HINFO",
      "RP",
      "SRV",
      "NAPTR",
      "CAA",
      "URI",
      "DS",
      "APL",
      "DHCID",
      "TLSA",
      "SVCB",
      "HTTPS",
    ],
  )
  assert.deepEqual(emptyForm("A"), { type: "A", address: "" })
  assert.deepEqual(emptyForm("NS"), { type: "NS", target: "" })
  assert.deepEqual(emptyForm("MX"), { type: "MX", preference: "10", exchange: "" })
  assert.deepEqual(emptyForm("TXT"), { type: "TXT", strings: [""] })
  assert.deepEqual(emptyForm("HINFO"), { type: "HINFO", hardware: "", system: "" })
  assert.deepEqual(emptyForm("RP"), { type: "RP", mailbox: "", textName: "" })
  assert.deepEqual(emptyForm("SRV"), { type: "SRV", priority: "0", weight: "0", port: "", target: "" })
  assert.deepEqual(emptyForm("URI"), { type: "URI", priority: "10", weight: "1", uri: "" })
  assert.equal(emptyForm("CDS"), null)
})

test("formErrors finds an empty field, a bad address, a bad number and a space in a name", () => {
  const keys = (form: RecordForm) =>
    Object.fromEntries(Object.entries(formErrors(form)).map(([path, phrase]) => [path, phrase?.key]))
  assert.deepEqual(keys({ type: "A", address: "" }), { address: "zones.fields.empty" })
  assert.deepEqual(keys({ type: "A", address: "192.168.1.300" }), { address: "zones.fields.ipv4Bad" })
  assert.deepEqual(keys({ type: "A", address: " 192.168.1.10 " }), {})
  assert.deepEqual(keys({ type: "A", address: "192.168.01.10" }), { address: "zones.fields.ipv4Bad" })
  assert.deepEqual(keys({ type: "A", address: "0.0.0.0" }), {})
  assert.deepEqual(keys({ type: "AAAA", address: "2001:db8::zz" }), { address: "zones.fields.ipv6Bad" })
  assert.deepEqual(keys({ type: "AAAA", address: "2001:db8::10" }), {})
  assert.deepEqual(keys({ type: "CNAME", target: "" }), { target: "zones.fields.empty" })
  assert.deepEqual(keys({ type: "DNAME", target: "a b" }), { target: "zones.form.nameSpace" })
  assert.deepEqual(keys({ type: "PTR", target: "nas" }), {})
  assert.deepEqual(keys({ type: "CNAME", target: "nas\\" }), { target: "zones.fields.nameEscape" })
  assert.deepEqual(keys({ type: "CNAME", target: "nas\\\\" }), {})
  assert.deepEqual(keys({ type: "MX", preference: "", exchange: "" }), {
    preference: "zones.fields.empty",
    exchange: "zones.fields.empty",
  })
  assert.deepEqual(keys({ type: "MX", preference: "65536", exchange: "mail" }), { preference: "zones.fields.number" })
  assert.deepEqual(formErrors({ type: "MX", preference: "x", exchange: "mail" }).preference?.values, {
    min: 0,
    max: 65535,
  })
  assert.deepEqual(keys({ type: "MX", preference: "0", exchange: "." }), {})
})

test("strictIpv4 refuses a leading zero, as the server does", () => {
  assert.equal(strictIpv4("192.168.1.10"), "192.168.1.10")
  assert.equal(strictIpv4("192.168.01.10"), null)
  assert.equal(strictIpv4("256.1.1.1"), null)
  assert.equal(strictIpv4("1.2.3"), null)
  assert.equal(formOf("A", "192.168.01.10", APEX), null)
})

const TEXT: Entry = { entry: { kind: "text" }, note: null }

function fields(entry: Entry): RecordForm | null {
  return entry.entry.kind === "fields" ? entry.entry.form : null
}

test("an add opens in the fields, and an edit reads its data or opens as text", () => {
  assert.deepEqual(fields(entryOnOpen("A", "", APEX, false)), { type: "A", address: "" })
  assert.deepEqual(entryOnOpen("LOC", "", APEX, false), TEXT)
  assert.deepEqual(fields(entryOnOpen("MX", "10 mail.home.arpa.", APEX, true)), {
    type: "MX",
    preference: "10",
    exchange: "mail",
  })
  assert.deepEqual(entryOnOpen("A", "\\# 4 C0A8010A", APEX, true), { ...TEXT, note: "openedAsText" })
  assert.deepEqual(entryOnOpen("LOC", "52 22 23 N 4 53 32 E -2m", APEX, true), TEXT)
  assert.deepEqual(fields(entryOnOpen("TXT", '"hi" "there"', APEX, true)), { type: "TXT", strings: ["hi", "there"] })
  assert.deepEqual(entryOnOpen("TXT", '"a\\009b"', APEX, true), { ...TEXT, note: "openedAsText" })
})

test("the type list from A through TXT to MX ends in the fields of MX", () => {
  const start = entryOnOpen("A", "", APEX, false)
  const txt = entryAfterType(start, "A", "TXT", "")
  assert.deepEqual(fields(txt.entry), { type: "TXT", strings: [""] })
  const mx = entryAfterType(txt.entry, "TXT", "MX", "")
  assert.deepEqual(fields(mx.entry), { type: "MX", preference: "10", exchange: "" })
})

test("text that a type without fields left gives way to the fields of the new type", () => {
  const loc = entryAfterType(entryOnOpen("A", "", APEX, false), "A", "LOC", "")
  assert.deepEqual(loc, { entry: TEXT, data: "" })
  const typed = entryAfterType(loc.entry, "LOC", "MX", "52 22 23 N 4 53 32 E -2m")
  assert.deepEqual(fields(typed.entry), { type: "MX", preference: "10", exchange: "" })
  assert.equal(typed.data, "52 22 23 N 4 53 32 E -2m")
})

test("a new type keeps text that the user chose for a type with fields, and clears the note", () => {
  const after = entryAfterType({ ...TEXT, note: "cannotHold" }, "A", "MX", "10 mail.home.arpa.")
  assert.deepEqual(after, { entry: TEXT, data: "10 mail.home.arpa." })
  assert.deepEqual(fields(entryAfterType(TEXT, "A", "MX", "  ").entry), { type: "MX", preference: "10", exchange: "" })
})

test("a new type in the fields starts its empty form and empties the data", () => {
  const start = entryOnOpen("A", "", APEX, false)
  const after = entryAfterType(start, "A", "CNAME", "stale")
  assert.deepEqual(fields(after.entry), { type: "CNAME", target: "" })
  assert.equal(after.data, "")
})

test("the switch writes the fields as text and reads the text back", () => {
  const form: Entry = {
    entry: { kind: "fields", form: { type: "MX", preference: "10", exchange: "mail" } },
    note: null,
  }
  const text = entryAfterSwitch(form, "MX", "", APEX)
  assert.deepEqual(text, { entry: TEXT, data: "10 mail.home.arpa." })
  assert.deepEqual(fields(entryAfterSwitch(text.entry, "MX", text.data, APEX).entry), {
    type: "MX",
    preference: "10",
    exchange: "mail",
  })
  assert.deepEqual(entryAfterSwitch(TEXT, "MX", "10 mail extra", APEX), {
    entry: { ...TEXT, note: "cannotHold" },
    data: "10 mail extra",
  })
})

test("Use the fields on empty text gives the empty form", () => {
  assert.deepEqual(fields(entryAfterSwitch(TEXT, "NS", "", APEX).entry), { type: "NS", target: "" })
})

test("the strings of TXT and HINFO are written in quotes, in the order of the rows", () => {
  assert.equal(formData({ type: "TXT", strings: ["v=spf1 -all"] }, APEX), '"v=spf1 -all"')
  assert.equal(
    formData({ type: "TXT", strings: ["k=rsa; p=AB", 'say "hi"', "café"] }, APEX),
    '"k=rsa; p=AB" "say \\"hi\\"" "caf\\195\\169"',
  )
  assert.equal(formData({ type: "TXT", strings: [""] }, APEX), '""')
  assert.equal(formData({ type: "HINFO", hardware: "ARM", system: "Linux 6.1" }, APEX), '"ARM" "Linux 6.1"')
})

test("TXT and HINFO read their strings back, quoted or plain", () => {
  assert.deepEqual(formOf("TXT", '"v=spf1 -all" "two" ""', APEX), { type: "TXT", strings: ["v=spf1 -all", "two", ""] })
  assert.deepEqual(formOf("TXT", 'hello "big world"', APEX), { type: "TXT", strings: ["hello", "big world"] })
  assert.deepEqual(formOf("TXT", '"caf\\195\\169 \\"x\\" a\\\\b"', APEX), { type: "TXT", strings: ['café "x" a\\b'] })
  assert.deepEqual(formOf("HINFO", '"ARM" "Linux"', APEX), { type: "HINFO", hardware: "ARM", system: "Linux" })
  assert.deepEqual(formOf("HINFO", "ARM Linux", APEX), { type: "HINFO", hardware: "ARM", system: "Linux" })
})

test("TXT and HINFO data that the fields cannot hold gives null", () => {
  assert.equal(formOf("TXT", "", APEX), null)
  assert.equal(formOf("TXT", "\\# 4 C0A8010A", APEX), null)
  assert.equal(formOf("TXT", '"a\\009b"', APEX), null)
  assert.equal(formOf("TXT", '"line\\010end"', APEX), null)
  assert.equal(formOf("TXT", '"a\\127"', APEX), null)
  // C1 controls, a zero-width space and a mark of text direction.
  assert.equal(formOf("TXT", '"a\\194\\133b"', APEX), null)
  assert.equal(formOf("TXT", '"a\\226\\128\\139b"', APEX), null)
  assert.equal(formOf("TXT", '"a\\226\\128\\174b"', APEX), null)
  assert.equal(formOf("TXT", '"a""b"', APEX), null)
  assert.deepEqual(formOf("TXT", "a\u00a0b", APEX), { type: "TXT", strings: ["a\u00a0b"] })
  assert.equal(formOf("TXT", '"\\255\\254"', APEX), null)
  assert.equal(formOf("TXT", '"open', APEX), null)
  // A plain word with an escape or a sign that the text reads in its own way.
  assert.equal(formOf("TXT", "a\\;b", APEX), null)
  assert.equal(formOf("TXT", "a;b", APEX), null)
  assert.equal(formOf("TXT", "(a)", APEX), null)
  assert.equal(formOf("HINFO", '"ARM"', APEX), null)
  assert.equal(formOf("HINFO", '"ARM" "Linux" "6.1"', APEX), null)
  assert.equal(formOf("HINFO", '"ARM" "Lin\\009ux"', APEX), null)
})

test("formErrors finds a string of more than 255 bytes, and takes an empty string", () => {
  const keys = (form: RecordForm) =>
    Object.fromEntries(Object.entries(formErrors(form)).map(([path, phrase]) => [path, phrase?.key]))
  assert.deepEqual(keys({ type: "TXT", strings: ["v=spf1 -all"] }), {})
  assert.deepEqual(keys({ type: "TXT", strings: ["a".repeat(255), "é".repeat(127)] }), {})
  assert.deepEqual(keys({ type: "TXT", strings: ["ok", ""] }), {})
  assert.deepEqual(keys({ type: "TXT", strings: [""] }), {})
  assert.deepEqual(keys({ type: "HINFO", hardware: "", system: "" }), {})
  assert.deepEqual(keys({ type: "TXT", strings: ["a".repeat(256)] }), { "strings.0": "zones.fields.stringLong" })
  assert.deepEqual(formErrors({ type: "TXT", strings: ["é".repeat(128)] })["strings.0"]?.values, { bytes: 256 })
  assert.deepEqual(keys({ type: "HINFO", hardware: "", system: "x".repeat(300) }), {
    system: "zones.fields.stringLong",
  })
  assert.deepEqual(keys({ type: "HINFO", hardware: "ARM", system: "Linux" }), {})
})

test("a record of empty strings opens in the fields and writes the same data back", () => {
  for (const [type, data] of [
    ["TXT", '""'],
    ["HINFO", '"" ""'],
  ] as const) {
    const form = formOf(type, data, APEX)
    assert.notEqual(form, null, data)
    if (form !== null) {
      assert.deepEqual(formErrors(form), {}, data)
      assert.equal(formData(form, APEX), data)
    }
  }
})

test("a TXT string with spaces at its ends keeps them", () => {
  assert.equal(formData({ type: "TXT", strings: [" padded "] }, APEX), '" padded "')
  assert.deepEqual(formOf("TXT", '" padded "', APEX), { type: "TXT", strings: [" padded "] })
})

test("the split of a long TXT string gives rows that the server takes", () => {
  const key = `p=${"A".repeat(400)}`
  const form = withSplit({ type: "TXT", strings: ["v=DKIM1", key] }, 1)
  assert.deepEqual(form.strings.slice(0, 1), ["v=DKIM1"])
  assert.equal(form.strings.length, 3)
  assert.equal(form.strings.slice(1).join(""), key)
  assert.deepEqual(formErrors(form), {})
})

const keysOf = (form: RecordForm) =>
  Object.fromEntries(Object.entries(formErrors(form)).map(([path, phrase]) => [path, phrase?.key]))

test("SRV and URI write their numbers, their target and their URI", () => {
  assert.equal(
    formData({ type: "SRV", priority: "0", weight: "5", port: "5060", target: "sip" }, APEX),
    "0 5 5060 sip.home.arpa.",
  )
  assert.equal(formData({ type: "SRV", priority: "0", weight: "0", port: "0", target: "." }, APEX), "0 0 0 .")
  assert.equal(
    formData({ type: "URI", priority: "10", weight: "1", uri: "ftp://ftp1.example.com/public" }, APEX),
    '10 1 "ftp://ftp1.example.com/public"',
  )
  assert.deepEqual(formOf("SRV", "0 5 5060 sip.home.arpa.", APEX), {
    type: "SRV",
    priority: "0",
    weight: "5",
    port: "5060",
    target: "sip",
  })
  assert.deepEqual(formOf("URI", "10 1 https://a.example/x", APEX), {
    type: "URI",
    priority: "10",
    weight: "1",
    uri: "https://a.example/x",
  })
})

test("SRV, URI and RP data that the fields cannot hold gives null", () => {
  assert.equal(formOf("SRV", "0 5 5060", APEX), null)
  assert.equal(formOf("SRV", "0 5 70000 sip.home.arpa.", APEX), null)
  assert.equal(formOf("SRV", "0 5 5060 sip", APEX), null)
  assert.equal(formOf("SRV", '0 5 "5060" sip.home.arpa.', APEX), null)
  assert.equal(formOf("URI", '10 1 "a\\009b"', APEX), null)
  assert.equal(formOf("URI", '10 "1" "x:"', APEX), null)
  assert.equal(formOf("RP", "admin.home.arpa.", APEX), null)
  assert.equal(formOf("RP", "admin info.home.arpa.", APEX), null)
  // An @ in a later label of the mailbox, which an address cannot hold.
  assert.equal(formOf("RP", "a.b@c.home.arpa. .", APEX), null)
})

test("NAPTR writes its strings in quotes and an empty replacement as the root", () => {
  assert.equal(
    formData(
      {
        type: "NAPTR",
        order: "100",
        preference: "10",
        flags: "S",
        service: "SIP+D2U",
        regexp: "",
        replacement: "_sip._udp",
      },
      APEX,
    ),
    '100 10 "S" "SIP+D2U" "" _sip._udp.home.arpa.',
  )
  const regexp = "!^.*$!sip:info@example.com!"
  const data = `100 10 "U" "E2U+sip" "${regexp}" .`
  assert.equal(
    formData(
      { type: "NAPTR", order: "100", preference: "10", flags: "U", service: "E2U+sip", regexp, replacement: "" },
      APEX,
    ),
    data,
  )
  assert.deepEqual(formOf("NAPTR", data, APEX), {
    type: "NAPTR",
    order: "100",
    preference: "10",
    flags: "U",
    service: "E2U+sip",
    regexp,
    replacement: "",
  })
})

test("the empty forms of NAPTR and CAA", () => {
  assert.deepEqual(emptyForm("NAPTR"), {
    type: "NAPTR",
    order: "100",
    preference: "10",
    flags: "",
    service: "",
    regexp: "",
    replacement: "",
  })
  assert.deepEqual(emptyForm("CAA"), { type: "CAA", critical: false, tag: "issue", tagName: "", value: "" })
})

test("NAPTR and CAA data that the fields cannot hold gives null", () => {
  assert.equal(formOf("NAPTR", '100 10 "S" "SIP+D2U" ""', APEX), null)
  assert.equal(formOf("NAPTR", '100 10 "S" "SIP\\010" "" .', APEX), null)
  assert.equal(formOf("NAPTR", '100 10 "S" "SIP" "" "_sip._udp.home.arpa."', APEX), null)
  assert.equal(formOf("CAA", '1 issue "letsencrypt.org"', APEX), null)
  assert.equal(formOf("CAA", '0 "issue" "letsencrypt.org"', APEX), null)
  assert.equal(formOf("CAA", '0 issue "a\\009b"', APEX), null)
  assert.equal(formOf("CAA", "\\# 4 00056973", APEX), null)
})

test("formErrors of NAPTR mirrors the rules of the server", () => {
  const naptr = {
    type: "NAPTR",
    order: "100",
    preference: "10",
    flags: "",
    service: "",
    regexp: "",
    replacement: "",
  } as const
  assert.deepEqual(keysOf(naptr), {})
  assert.deepEqual(keysOf({ ...naptr, flags: "S+" }), { flags: "zones.fields.flagsBad" })
  assert.deepEqual(keysOf({ ...naptr, flags: "Sa1" }), {})
  assert.deepEqual(keysOf({ ...naptr, regexp: "!x!y!", replacement: "sip" }), {
    replacement: "zones.fields.naptrBoth",
  })
  assert.deepEqual(keysOf({ ...naptr, regexp: "!x!y!", replacement: "." }), {})
  assert.deepEqual(keysOf({ ...naptr, service: "x".repeat(256) }), { service: "zones.fields.stringLong" })
  assert.deepEqual(keysOf({ ...naptr, order: "65536", preference: "" }), {
    order: "zones.fields.number",
    preference: "zones.fields.empty",
  })
  assert.deepEqual(keysOf({ ...naptr, replacement: "a b" }), { replacement: "zones.form.nameSpace" })
})

test("formErrors of SRV and URI", () => {
  const srv = { type: "SRV", priority: "0", weight: "0", port: "", target: "" } as const
  assert.deepEqual(keysOf(srv), { port: "zones.fields.empty", target: "zones.fields.empty" })
  assert.deepEqual(keysOf({ ...srv, port: "65535", target: "." }), {})
  assert.deepEqual(keysOf({ ...srv, weight: "-1", port: "443", target: "sip" }), { weight: "zones.fields.number" })
  const uri = { type: "URI", priority: "10", weight: "1", uri: "" } as const
  assert.deepEqual(keysOf(uri), { uri: "zones.fields.empty" })
  assert.deepEqual(keysOf({ ...uri, uri: "example.com" }), { uri: "zones.fields.uriBad" })
  assert.deepEqual(keysOf({ ...uri, uri: "1ftp://x" }), { uri: "zones.fields.uriBad" })
  assert.deepEqual(keysOf({ ...uri, uri: "mailto:a@b.example" }), {})
  // A URI holds no 255 byte limit, as on the server.
  assert.deepEqual(keysOf({ ...uri, uri: `https://a.example/${"x".repeat(300)}` }), {})
})

test("CAA writes the critical flag, the tag in small letters and the value in quotes", () => {
  const caa = { type: "CAA", critical: false, tag: "issue", tagName: "", value: "letsencrypt.org" } as const
  assert.equal(formData(caa, APEX), '0 issue "letsencrypt.org"')
  assert.equal(
    formData({ ...caa, critical: true, tag: "iodef", value: "mailto:a@b.example" }, APEX),
    '128 iodef "mailto:a@b.example"',
  )
  assert.equal(formData({ ...caa, tag: "other", tagName: "TBS", value: "x" }, APEX), '0 tbs "x"')
  assert.equal(formData({ ...caa, value: "" }, APEX), '0 issue ""')
  assert.deepEqual(formOf("CAA", '128 issuewild ";"', APEX), {
    type: "CAA",
    critical: true,
    tag: "issuewild",
    tagName: "",
    value: ";",
  })
  assert.deepEqual(formOf("CAA", '0 tbs "Unknown"', APEX), {
    type: "CAA",
    critical: false,
    tag: "other",
    tagName: "tbs",
    value: "Unknown",
  })
  assert.deepEqual(formOf("CAA", "0 ISSUE letsencrypt.org", APEX), { ...caa })
})

test("formErrors of CAA", () => {
  const caa = { type: "CAA", critical: false, tag: "issue", tagName: "", value: "" } as const
  assert.deepEqual(keysOf(caa), {})
  assert.deepEqual(keysOf({ ...caa, tag: "other" }), { tagName: "zones.fields.empty" })
  assert.deepEqual(keysOf({ ...caa, tag: "other", tagName: "a-b" }), { tagName: "zones.fields.tagBad" })
  assert.deepEqual(keysOf({ ...caa, tag: "other", tagName: "x".repeat(256) }), { tagName: "zones.fields.stringLong" })
  assert.deepEqual(keysOf({ ...caa, tag: "iodef", value: "" }), { value: "zones.fields.reportBad" })
  assert.deepEqual(keysOf({ ...caa, tag: "iodef", value: "ftp://x" }), { value: "zones.fields.reportBad" })
  assert.deepEqual(keysOf({ ...caa, tag: "iodef", value: "https:ca.example" }), { value: "zones.fields.reportBad" })
  assert.deepEqual(keysOf({ ...caa, tag: "iodef", value: "HTTPS://ca.example/report" }), {})
  assert.deepEqual(keysOf({ ...caa, tag: "iodef", value: "mailto:security@home.arpa" }), {})
  // The value of a CAA record has no 255 byte limit.
  assert.deepEqual(keysOf({ ...caa, tag: "other", tagName: "x", value: "v".repeat(300) }), {})
})

test("RP writes a mailbox as a name, and reads it back as an address", () => {
  assert.equal(
    formData({ type: "RP", mailbox: "first.last@home.arpa", textName: "info" }, APEX),
    "first\\.last.home.arpa. info.home.arpa.",
  )
  assert.deepEqual(formOf("RP", "first\\.last.home.arpa. info.home.arpa.", APEX), {
    type: "RP",
    mailbox: "first.last@home.arpa",
    textName: "info",
  })
  assert.equal(formData({ type: "RP", mailbox: "", textName: "" }, APEX), ". .")
  assert.deepEqual(formOf("RP", ". .", APEX), { type: "RP", mailbox: "", textName: "" })
  assert.equal(formData({ type: "RP", mailbox: "admin", textName: "." }, APEX), "admin.home.arpa. .")
  assert.equal(formData({ type: "RP", mailbox: "admin@example.com.", textName: "" }, APEX), "admin.example.com. .")
  assert.deepEqual(formOf("RP", "admin.example.com. .", APEX), {
    type: "RP",
    mailbox: "admin@example.com",
    textName: "",
  })
  assert.deepEqual(formOf("RP", "admin. .", APEX), { type: "RP", mailbox: "admin.", textName: "" })
  // A first label with an escape other than a dot stays a name.
  assert.deepEqual(formOf("RP", "a\\032b.home.arpa. .", APEX), { type: "RP", mailbox: "a\\032b", textName: "" })
  assert.equal(formData({ type: "RP", mailbox: "a\\032b", textName: "" }, APEX), "a\\032b.home.arpa. .")
  // The server escapes . \ " ( ) ; @ and $ in a label, and so does the mailbox.
  assert.deepEqual(formOf("RP", "a\\@b.home.arpa. .", APEX), { type: "RP", mailbox: "a@b@home.arpa", textName: "" })
  assert.equal(formData({ type: "RP", mailbox: "a@b@home.arpa", textName: "" }, APEX), "a\\@b.home.arpa. .")
  assert.deepEqual(formOf("RP", "bob\\$smith.example.com. .", APEX), {
    type: "RP",
    mailbox: "bob$smith@example.com",
    textName: "",
  })
  assert.equal(
    formData({ type: "RP", mailbox: "bob$smith@example.com", textName: "" }, APEX),
    "bob\\$smith.example.com. .",
  )
  assert.equal(
    formData({ type: "RP", mailbox: 'a"(b);c@x.example', textName: "" }, APEX),
    'a\\"\\(b\\)\\;c.x.example. .',
  )
  // A byte of that set that is not escaped is text that the address cannot hold.
  assert.equal(formOf("RP", "a@b.home.arpa. .", APEX), null)
  assert.equal(formData({ type: "RP", mailbox: "a\\b.c@home.arpa", textName: "" }, APEX), "a\\\\b\\.c.home.arpa. .")
  assert.deepEqual(formOf("RP", "a\\\\b\\.c.home.arpa. .", APEX), {
    type: "RP",
    mailbox: "a\\b.c@home.arpa",
    textName: "",
  })
})

test("formErrors of RP", () => {
  assert.deepEqual(keysOf({ type: "RP", mailbox: "", textName: "" }), {})
  assert.deepEqual(keysOf({ type: "RP", mailbox: "@home.arpa", textName: "" }), { mailbox: "zones.fields.empty" })
  assert.deepEqual(keysOf({ type: "RP", mailbox: "admin@ ", textName: "" }), { mailbox: "zones.fields.empty" })
  assert.deepEqual(keysOf({ type: "RP", mailbox: "a b@home.arpa", textName: "" }), { mailbox: "zones.form.nameSpace" })
  assert.deepEqual(keysOf({ type: "RP", mailbox: "admin@home\\", textName: "x\\" }), {
    mailbox: "zones.fields.nameEscape",
    textName: "zones.fields.nameEscape",
  })
})

// A mixed-case example reads back to data that sameData takes as the same.
function assertSameUpToCase(type: string, data: string) {
  const form = formOf(type, data, APEX)
  assert.notEqual(form, null, data)
  if (form !== null) assert.ok(sameData(type, formData(form, APEX), data), data)
}

test("the names of RP and SRV compare without regard to case", () => {
  assertSameUpToCase("RP", "Admin.Home.Arpa. INFO.home.arpa.")
  assertSameUpToCase("SRV", "0 5 5060 SIP.Home.Arpa.")
  assert.ok(!sameData("RP", "a.home.arpa. .", "b.home.arpa. ."))
})

test("the replacement of NAPTR compares without regard to case, and its strings with it", () => {
  assertSameUpToCase("NAPTR", '100 10 "S" "SIP+D2U" "" _SIP._udp.Home.Arpa.')
  assert.ok(!sameData("NAPTR", '100 10 "S" "SIP+D2U" "" .', '100 10 "s" "SIP+D2U" "" .'))
  assert.ok(sameData("NAPTR", '100 10 "S" "x y" "" A.', '100  10 "S" "x y" "" a.'))
})

// A DS digest of SHA-256, 32 bytes, as the server writes it.
const DIGEST = "3E8A1F0B2C4D6E8F00112233445566778899AABBCCDDEEFF0011223344556677"

test("DS starts on Pick one and SHA-256, and writes its digest in capitals with no separator", () => {
  assert.deepEqual(emptyForm("DS"), { type: "DS", keyTag: "", algorithm: "", digestType: "2", digest: "" })
  const ds = { type: "DS", keyTag: " 12345 ", algorithm: "13", digestType: "2", digest: "" } as const
  assert.equal(formData({ ...ds, digest: DIGEST.toLowerCase() }, APEX), `12345 13 2 ${DIGEST}`)
  assert.equal(formData({ ...ds, digest: "3e:8a 1f\n0b\t2c" }, APEX), "12345 13 2 3E8A1F0B2C")
  assert.equal(formData(ds, APEX), "12345 13 2")
  assert.deepEqual(formOf("DS", `12345 13 2 ${DIGEST}`, APEX), { ...ds, keyTag: "12345", digest: DIGEST })
  // RFC 4034 section 5.3 lets the digest stand in several words, and the server joins them.
  assert.deepEqual(formOf("DS", "12345 13 2 3e8a 1F0B", APEX), { ...ds, keyTag: "12345", digest: "3e8a1F0B" })
  assert.deepEqual(formOf("DS", "12345 13 2", APEX), { ...ds, keyTag: "12345" })
})

test("DS data that the fields cannot hold gives null", () => {
  for (const data of [
    `12345 ECDSAP256SHA256 2 ${DIGEST}`,
    `12345 2 2 ${DIGEST}`,
    `12345 013 2 ${DIGEST}`,
    `12345 13 7 ${DIGEST}`,
    `70000 13 2 ${DIGEST}`,
    `12345 13 2 "${DIGEST}"`,
    `12345 13 2 3E:8A`,
    `12345 13 2 3E\\065`,
    "12345 13",
    "\\# 4 30390D02",
  ])
    assert.equal(formOf("DS", data, APEX), null, data)
})

test("formErrors of DS: the picks, and the hex and its length by the digest type", () => {
  const ds = { type: "DS", keyTag: "12345", algorithm: "13", digestType: "2", digest: DIGEST } as const
  assert.deepEqual(keysOf(ds), {})
  assert.deepEqual(keysOf({ ...ds, keyTag: "", algorithm: "", digest: "" }), {
    keyTag: "zones.fields.empty",
    algorithm: "zones.fields.pickEmpty",
    digest: "zones.fields.empty",
  })
  assert.deepEqual(keysOf({ ...ds, digest: `${DIGEST}G` }), { digest: "zones.fields.hexBad" })
  assert.deepEqual(keysOf({ ...ds, digest: `${DIGEST}A` }), { digest: "zones.fields.hexBad" })
  assert.deepEqual(formErrors({ ...ds, digestType: "1" }).digest, {
    key: "zones.fields.hexLength",
    values: { bytes: 20, digits: 40, entered: 64 },
  })
  assert.deepEqual(keysOf({ ...ds, digestType: "4", digest: DIGEST.repeat(2).slice(0, 96) }), {})
  for (const type of ["3", "5", "6"]) assert.deepEqual(keysOf({ ...ds, digestType: type }), {}, type)
  assert.deepEqual(keysOf({ ...ds, digest: DIGEST.replace(/(..)/g, "$1:") }), {})
})

test("SSHFP starts on Pick one and SHA-256, and reads its fingerprint back", () => {
  assert.deepEqual(emptyForm("SSHFP"), { type: "SSHFP", algorithm: "", fingerprintType: "2", fingerprint: "" })
  const sshfp = { type: "SSHFP", algorithm: "4", fingerprintType: "2", fingerprint: DIGEST } as const
  assert.equal(formData({ ...sshfp, fingerprint: "3e:8a" }, APEX), "4 2 3E8A")
  assert.equal(formData({ ...sshfp, fingerprint: " " }, APEX), "4 2")
  assert.deepEqual(formOf("SSHFP", `4 2 ${DIGEST}`, APEX), sshfp)
  assert.deepEqual(formOf("SSHFP", "4 2", APEX), { ...sshfp, fingerprint: "" })
  for (const data of [`5 2 ${DIGEST}`, `4 3 ${DIGEST}`, `04 2 ${DIGEST}`, "4", `4 2 ${DIGEST} "x"`])
    assert.equal(formOf("SSHFP", data, APEX), null, data)
})

test("formErrors of SSHFP: the pick, and the length of the fingerprint by its type", () => {
  const sshfp = { type: "SSHFP", algorithm: "4", fingerprintType: "2", fingerprint: DIGEST } as const
  assert.deepEqual(keysOf(sshfp), {})
  assert.deepEqual(keysOf({ ...sshfp, algorithm: "", fingerprint: "" }), {
    algorithm: "zones.fields.pickEmpty",
    fingerprint: "zones.fields.empty",
  })
  assert.deepEqual(keysOf({ ...sshfp, fingerprintType: "1", fingerprint: DIGEST.slice(0, 40) }), {})
  assert.deepEqual(formErrors({ ...sshfp, fingerprintType: "1" }).fingerprint, {
    key: "zones.fields.hexLength",
    values: { bytes: 20, digits: 40, entered: 64 },
  })
})

test("an empty field ends the line, so no later part moves into its place", () => {
  assert.equal(formData({ type: "SSHFP", algorithm: "", fingerprintType: "2", fingerprint: "05" }, APEX), "")
  assert.equal(formData({ type: "DS", keyTag: "1", algorithm: "", digestType: "2", digest: "05" }, APEX), "1")
  assert.equal(formData({ type: "SRV", priority: "0", weight: "", port: "5060", target: "sip" }, APEX), "0")
  assert.equal(formData({ type: "MX", preference: "", exchange: "mail" }, APEX), "")
})

// The networks of APL, each as the server writes it (write_text). A "!"
// marks a network left out.
const aplOf = (...networks: string[]): RecordForm => ({
  type: "APL",
  networks: networks.map((network) => ({ network: network.replace(/^!/, ""), leaveOut: network.startsWith("!") })),
})

test("APL starts with one row, and writes each network with its family and its !", () => {
  assert.deepEqual(emptyForm("APL"), { type: "APL", networks: [{ network: "", leaveOut: false }] })
  assert.equal(formData(aplOf(" 192.168.0.0/16 ", "!2001:db8::/32"), APEX), "1:192.168.0.0/16 !2:2001:db8::/32")
  for (const data of [
    "1:192.168.32.0/21 !1:192.168.38.0/28",
    "1:224.0.0.0/4 2:ff00::/8",
    "!1:0.0.0.0/0",
    "2:::ffff:192.0.2.0/120",
    "1:10.0.0.0/08",
  ]) {
    const form = formOf("APL", data, APEX)
    assert.notEqual(form, null, data)
    if (form !== null) assert.equal(formData(form, APEX), data, data)
    if (form !== null) assert.deepEqual(formErrors(form), {}, data)
  }
  assert.deepEqual(formOf("APL", "!2:2001:db8::/32", APEX), {
    type: "APL",
    networks: [{ network: "2001:db8::/32", leaveOut: true }],
  })
})

test("APL data that the fields cannot hold gives null, and so does a record with no networks", () => {
  for (const data of [
    "",
    "\\# 0",
    "01:10.0.0.0/8",
    "2:10.0.0.0/8",
    "1:2001:db8::/32",
    "3:1.2.3.4/8",
    '"1:10.0.0.0/8"',
    "1:10.0.0.0",
    "1:10.0.0.0/+8",
    "1:010.0.0.0/8",
    "1:10.0.0/8",
    "1:10.0.0.0/8 x",
    "!!1:10.0.0.0/8",
  ])
    assert.equal(formOf("APL", data, APEX), null, data)
})

test("formErrors of APL: each row needs a network, read as the server reads it", () => {
  assert.deepEqual(keysOf(aplOf("")), { "networks.0": "zones.fields.empty" })
  for (const network of ["10.0.0.0", "10.0.0.0/x", "1:10.0.0.0/8", "10.0.0.0 /8", "10.0.0/8", "10.0.0.0/8/8"])
    assert.deepEqual(keysOf(aplOf(network)), { "networks.0": "zones.fields.networkBad" }, network)
  assert.deepEqual(formErrors(aplOf("10.0.0.0/33"))["networks.0"], {
    key: "zones.fields.prefixLong",
    values: { max: 32 },
  })
  assert.deepEqual(formErrors(aplOf("::/129"))["networks.0"], { key: "zones.fields.prefixLong", values: { max: 128 } })
  const bits = (network: string) => formErrors(aplOf(network))["networks.0"]?.values
  assert.deepEqual(bits("192.168.1.1/24"), { network: "192.168.1.0/24" })
  assert.deepEqual(bits("10.1.0.0/0"), { network: "0.0.0.0/0" })
  assert.deepEqual(bits("192.168.1.130/25"), { network: "192.168.1.128/25" })
  assert.deepEqual(bits("2001:db8::1/32"), { network: "2001:db8::/32" })
  assert.deepEqual(keysOf(aplOf("::ffff:192.0.2.0/120")), {})
  assert.deepEqual(keysOf(aplOf("192.168.1.1/32")), {})
  assert.deepEqual(keysOf(aplOf("10.0.0.0/8", "!")), { "networks.1": "zones.fields.empty" })
  // A line ends at its first empty row.
  assert.equal(formData(aplOf("", "10.0.0.0/8"), APEX), "")
})

// The example of RFC 4701 section 3.6.1, which the server manual gives.
const IDENTITY = "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="

test("DHCID leaves out spaces and line ends, and joins the words of its base64", () => {
  assert.deepEqual(emptyForm("DHCID"), { type: "DHCID", identity: "" })
  assert.equal(formData({ type: "DHCID", identity: " AAIBY2/A\nuCcc\tgoJb " }, APEX), "AAIBY2/AuCccgoJb")
  assert.deepEqual(formOf("DHCID", "AAIBY2/AuCccgoJbsaxc Qc9TUapptP69lOjxfNuVAA2kjEA=", APEX), {
    type: "DHCID",
    identity: IDENTITY,
  })
  for (const data of ["", "\\# 0", '"AAIB"', "AAIB!", "AAIBY", "Zh==", "AAI\\=", "Zg=a"])
    assert.equal(formOf("DHCID", data, APEX), null, data)
})

test("formErrors of DHCID: base64 as the server reads it", () => {
  const dhcid = (identity: string) => ({ type: "DHCID", identity }) as const
  assert.deepEqual(keysOf(dhcid("")), { identity: "zones.fields.empty" })
  for (const identity of ["AAIBY", "AAIB!", "Z===", "Zg=a", "Zm8==", "Zg"])
    assert.deepEqual(keysOf(dhcid(identity)), { identity: "zones.fields.base64Bad" }, identity)
  // Bits that the "=" pads, which no encoder sets.
  for (const identity of ["Zh==", "Zm9=", "AAJ="])
    assert.deepEqual(keysOf(dhcid(identity)), { identity: "zones.fields.base64Pad" }, identity)
  for (const identity of ["AAI=", "Zg==", "Zm8=", "Zm9v Ym Fy", "Zg= =", IDENTITY])
    assert.deepEqual(keysOf(dhcid(identity)), {}, identity)
})

test("two texts of one APL record are the same data, so an unchanged edit adds nothing", () => {
  assert.ok(sameData("APL", "2:2001:DB8::/32 1:10.0.0.0/08", "2:2001:db8::/32 1:10.0.0.0/8"))
  assert.ok(sameData("APL", "!01:10.0.0.0/8", "!1:10.0.0.0/8"))
  const old = "lists.home.arpa. 300 IN APL 2:2001:db8::/32 1:10.0.0.0/8"
  assert.equal(editOfRow(old, "2:2001:DB8::/32 1:10.0.0.0/08"), null)
  for (const other of ["1:10.0.0.0/8 2:2001:db8::/32", "2:2001:db8::/32 !1:10.0.0.0/8", "2:2001:db8::/32 1:10.0.0.0/9"])
    assert.ok(!sameData("APL", "2:2001:db8::/32 1:10.0.0.0/8", other), other)
  assert.ok(!sameData("APL", "1:x/8", "1:X/8"))
})

// A SHA-256 hash of TLSA, 32 bytes, as the server writes it.
const HASH = "DD6D23ED338B24A325764C9639D762089DC276A9E83FEF2D74E9042BCADA9A77"

const tlsa = (association: string, matching = "1"): TlsaForm => ({
  type: "TLSA",
  usage: "3",
  selector: "1",
  matching,
  association,
  made: null,
})

test("TLSA starts at 3 1 1, and writes its data in capitals with no separator", () => {
  assert.deepEqual(emptyForm("TLSA"), tlsa(""))
  assert.equal(formData(tlsa(HASH.toLowerCase()), APEX), `3 1 1 ${HASH}`)
  assert.equal(formData(tlsa("dd:6d 23\ned\t33"), APEX), "3 1 1 DD6D23ED33")
  assert.equal(formData(tlsa(" "), APEX), "3 1 1")
  assert.deepEqual(formOf("TLSA", `3 1 1 ${HASH}`, APEX), tlsa(HASH))
  // RFC 6698 section 2.2 lets the data stand in several words, and the server joins them.
  assert.deepEqual(formOf("TLSA", `3 1 1 ${HASH.slice(0, 28)} ${HASH.slice(28).toLowerCase()}`, APEX), {
    ...tlsa(HASH.slice(0, 28) + HASH.slice(28).toLowerCase()),
  })
  assert.deepEqual(formOf("TLSA", "2 0 0 30820122", APEX), {
    type: "TLSA",
    usage: "2",
    selector: "0",
    matching: "0",
    association: "30820122",
    made: null,
  })
  assert.deepEqual(formOf("TLSA", "3 1 1", APEX), tlsa(""))
})

test("TLSA data that the fields cannot hold gives null", () => {
  for (const data of [
    `DANE-EE SPKI SHA2-256 ${HASH}`,
    `dane-ee 1 1 ${HASH}`,
    `4 1 1 ${HASH}`,
    `3 2 1 ${HASH}`,
    `3 1 3 ${HASH}`,
    "255 255 255",
    `03 1 1 ${HASH}`,
    `3 1 1 "${HASH}"`,
    "3 1 1 DD:6D",
    "3 1 1 DD\\065",
    "3 1",
    "\\# 3 030101",
  ])
    assert.equal(formOf("TLSA", data, APEX), null, data)
})

test("formErrors of TLSA: hex, and the length that the matching type fixes", () => {
  assert.deepEqual(keysOf(tlsa(HASH)), {})
  assert.deepEqual(keysOf(tlsa("")), { association: "zones.fields.empty" })
  assert.deepEqual(keysOf(tlsa("", "0")), { association: "zones.fields.empty" })
  assert.deepEqual(keysOf(tlsa(`${HASH}G`)), { association: "zones.fields.hexBad" })
  assert.deepEqual(keysOf(tlsa(`${HASH}A`)), { association: "zones.fields.hexBad" })
  assert.deepEqual(formErrors(tlsa("ABCD")).association, {
    key: "zones.fields.hexLength",
    values: { bytes: 32, digits: 64, entered: 4 },
  })
  assert.deepEqual(formErrors(tlsa(HASH, "2")).association, {
    key: "zones.fields.hexLength",
    values: { bytes: 64, digits: 128, entered: 64 },
  })
  assert.deepEqual(keysOf(tlsa(HASH.repeat(2), "2")), {})
  // Full holds the certificate or the key itself, of any length but none.
  for (const association of ["AB", HASH, HASH.repeat(30)])
    assert.deepEqual(keysOf(tlsa(association, "0")), {}, association)
  assert.deepEqual(keysOf(tlsa(HASH.replace(/(..)/g, "$1:"))), {})
})

test("PEM text writes the data that the console made, and its problem is the error", () => {
  const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
  const withMade = (made: Made | null): RecordForm => ({ ...tlsa(pem), made })
  assert.equal(formData(withMade({ kind: "data", hex: HASH }), APEX), `3 1 1 ${HASH}`)
  // While the data is still to come, the line has none, and the dialog waits.
  assert.equal(formData(withMade({ kind: "waiting" }), APEX), "3 1 1")
  assert.ok(formWaits(withMade({ kind: "waiting" })))
  assert.deepEqual(keysOf(withMade({ kind: "waiting" })), {})
  assert.ok(!formWaits(withMade({ kind: "data", hex: HASH })))
  assert.ok(!formWaits(tlsa(HASH)))
  assert.deepEqual(keysOf(withMade({ kind: "data", hex: HASH })), {})
  const problem = { kind: "problem" as const, phrase: { key: "zones.fields.noHash", values: {} } }
  assert.equal(formData(withMade(problem), APEX), "3 1 1")
  assert.deepEqual(keysOf(withMade(problem)), { association: "zones.fields.noHash" })
  // The switch to the text gives the data, never the PEM text.
  const switched = entryAfterSwitch(
    { entry: { kind: "fields", form: withMade({ kind: "data", hex: HASH }) }, note: null },
    "TLSA",
    "",
    APEX,
  )
  assert.equal(switched.data, `3 1 1 ${HASH}`)
  // While the data is still to come, the switch keeps the fields and the paste.
  const waiting: Entry = { entry: { kind: "fields", form: withMade({ kind: "waiting" }) }, note: null }
  assert.deepEqual(entryAfterSwitch(waiting, "TLSA", "", APEX), { entry: waiting, data: "" })
})

test("hex that differs only in case or in its words is the same data", () => {
  assertSameUpToCase("TLSA", `3 1 1 ${HASH.toLowerCase()}`)
  assert.ok(sameData("TLSA", `3 1 1 ${HASH.slice(0, 28)} ${HASH.slice(28)}`, `3 1 1 ${HASH.toLowerCase()}`))
  assert.ok(sameData("DS", `12345 13 2 ${DIGEST.toLowerCase()}`, `12345 13 2 ${DIGEST}`))
  assert.ok(sameData("SSHFP", `4 2 ${DIGEST.toLowerCase()}`, `4 2 ${DIGEST}`))
  const old = `_443._tcp.www.home.arpa. 300 IN TLSA 3 1 1 ${HASH}`
  assert.equal(editOfRow(old, `3 1 1 ${HASH.toLowerCase()}`), null)
  // A number compares by its value, and a name as written.
  assert.ok(sameData("TLSA", `03 1 1 ${HASH}`, `3 1 1 ${HASH.toLowerCase()}`))
  assert.ok(sameData("DS", `012345 013 02 ${DIGEST}`, `12345 13 2 ${DIGEST}`))
  assert.ok(!sameData("TLSA", `DANE-EE 1 1 ${HASH}`, `3 1 1 ${HASH}`))
  assert.ok(!sameData("TLSA", `0256 1 1 ${HASH}`, `256 1 1 ${HASH}`))
  for (const other of [`2 1 1 ${HASH}`, `3 1 2 ${HASH}`, `3 1 1 ${HASH.slice(2)}AA`, "3 1 1"])
    assert.ok(!sameData("TLSA", `3 1 1 ${HASH}`, other), other)
  assert.ok(!sameData("SSHFP", "4 2 AB", "4 2 AB 12"))
  assert.ok(!sameData("TLSA", '3 1 1 "ab"', '3 1 1 "AB"'))
})

test("formEdited counts a typed field, a button and the switch, and not a change taken back", () => {
  const fields = { name: "txt", type: "TXT", ttl: "", data: "" }
  const opened = { fields, entry: { kind: "fields" as const, form: { type: "TXT" as const, strings: ["a"] } } }
  assert.equal(formEdited(opened, structuredClone(opened)), false)
  assert.equal(formEdited(opened, { ...opened, fields: { ...fields, ttl: "60" } }), true)
  // "Add a string" adds an empty row: a button and no typing.
  assert.equal(
    formEdited(opened, { ...opened, entry: { kind: "fields", form: { type: "TXT", strings: ["a", ""] } } }),
    true,
  )
  const split = withSplit({ type: "TXT", strings: ["x".repeat(300)] }, 0)
  assert.equal(
    formEdited(
      { ...opened, entry: { kind: "fields", form: { type: "TXT", strings: ["x".repeat(300)] } } },
      { ...opened, entry: { kind: "fields", form: split } },
    ),
    true,
  )
  assert.equal(formEdited(opened, { ...opened, entry: { kind: "text" } }), true)
  // A type changed and changed back is no change.
  assert.equal(
    formEdited(opened, {
      fields: { ...fields, type: "TXT" },
      entry: { kind: "fields", form: { type: "TXT", strings: ["a"] } },
    }),
    false,
  )
})
