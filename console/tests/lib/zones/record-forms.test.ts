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
  assert.equal(formOf("TXT", '"hello"', APEX), null)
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
  assert.deepEqual(["A", "AAAA", "CNAME", "DNAME", "PTR", "NS", "MX", "TXT", "SRV"].filter(hasForm), [
    "A",
    "AAAA",
    "CNAME",
    "DNAME",
    "PTR",
    "NS",
    "MX",
  ])
  assert.deepEqual(emptyForm("A"), { type: "A", address: "" })
  assert.deepEqual(emptyForm("NS"), { type: "NS", target: "" })
  assert.deepEqual(emptyForm("MX"), { type: "MX", preference: "10", exchange: "" })
  assert.equal(emptyForm("TXT"), null)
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
  assert.deepEqual(entryOnOpen("TXT", "", APEX, false), TEXT)
  assert.deepEqual(fields(entryOnOpen("MX", "10 mail.home.arpa.", APEX, true)), {
    type: "MX",
    preference: "10",
    exchange: "mail",
  })
  assert.deepEqual(entryOnOpen("A", "\\# 4 C0A8010A", APEX, true), { ...TEXT, note: "openedAsText" })
  assert.deepEqual(entryOnOpen("TXT", '"hi"', APEX, true), TEXT)
})

test("the type list from A through TXT to MX ends in the fields of MX", () => {
  const start = entryOnOpen("A", "", APEX, false)
  const txt = entryAfterType(start, "A", "TXT", "")
  assert.deepEqual(txt, { entry: TEXT, data: "" })
  const typed = entryAfterType(txt.entry, "TXT", "MX", '"hello"')
  assert.deepEqual(fields(typed.entry), { type: "MX", preference: "10", exchange: "" })
  assert.equal(typed.data, '"hello"')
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
