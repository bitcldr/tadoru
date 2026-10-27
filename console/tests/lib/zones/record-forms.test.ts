import assert from "node:assert/strict"
import { test } from "node:test"

import {
  emptyForm,
  type Entry,
  entryAfterSwitch,
  entryAfterType,
  entryOnOpen,
  formData,
  formErrors,
  formOf,
  hasForm,
  type RecordForm,
  strictIpv4,
  withSplit,
} from "../../../lib/zones/record-forms.ts"
import { sameData } from "../../../lib/zones/records-draft.ts"

const APEX = "home.arpa."

// The example data of each type, as "The types you can write" in
// manual/zones.md of the server gives it, with each name absolute, as the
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
]

test("the data of each example reads into the fields and back, byte for byte", () => {
  for (const [type, data] of EXAMPLES) {
    const form = formOf(type, data, APEX)
    assert.notEqual(form, null, type)
    if (form !== null) assert.equal(formData(form, APEX), data, type)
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
  assert.equal(formOf("SRV", "0 5 5060 sip.home.arpa.", APEX), null)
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
  assert.deepEqual(["A", "AAAA", "CNAME", "DNAME", "PTR", "NS", "MX", "TXT", "HINFO", "SRV"].filter(hasForm), [
    "A",
    "AAAA",
    "CNAME",
    "DNAME",
    "PTR",
    "NS",
    "MX",
    "TXT",
    "HINFO",
  ])
  assert.deepEqual(emptyForm("A"), { type: "A", address: "" })
  assert.deepEqual(emptyForm("NS"), { type: "NS", target: "" })
  assert.deepEqual(emptyForm("MX"), { type: "MX", preference: "10", exchange: "" })
  assert.deepEqual(emptyForm("TXT"), { type: "TXT", strings: [""] })
  assert.deepEqual(emptyForm("HINFO"), { type: "HINFO", hardware: "", system: "" })
  assert.equal(emptyForm("SRV"), null)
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
  assert.deepEqual(entryOnOpen("SRV", "", APEX, false), TEXT)
  assert.deepEqual(fields(entryOnOpen("MX", "10 mail.home.arpa.", APEX, true)), {
    type: "MX",
    preference: "10",
    exchange: "mail",
  })
  assert.deepEqual(entryOnOpen("A", "\\# 4 C0A8010A", APEX, true), { ...TEXT, note: "openedAsText" })
  assert.deepEqual(entryOnOpen("SRV", "0 5 5060 sip.home.arpa.", APEX, true), TEXT)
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
  const srv = entryAfterType(entryOnOpen("A", "", APEX, false), "A", "SRV", "")
  assert.deepEqual(srv, { entry: TEXT, data: "" })
  const typed = entryAfterType(srv.entry, "SRV", "MX", "0 5 5060 sip.home.arpa.")
  assert.deepEqual(fields(typed.entry), { type: "MX", preference: "10", exchange: "" })
  assert.equal(typed.data, "0 5 5060 sip.home.arpa.")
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
