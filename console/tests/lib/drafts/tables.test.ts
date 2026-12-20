import assert from "node:assert/strict"
import { test } from "node:test"

import {
  entriesOf,
  entryEdited,
  entryInputs,
  entryName,
  entryOf,
  entrySummary,
  entryTitle,
  hidesNote,
  isTableKey,
  type MemberKind,
  ruleWords,
  TABLE_MEMBERS,
  type TableKey,
} from "../../../lib/drafts/tables.ts"
import { readFixture, withZone } from "../../helpers.ts"

type Property = { type?: string | string[]; enum?: unknown[]; default?: unknown; items?: unknown }

const SCHEMAS: Record<TableKey, string> = {
  forward: "Forward",
  negative_trust_anchor: "NegativeTrustAnchor",
  "zones.transfer.allow": "TransferAllow",
}

function schemaOf(table: TableKey): { properties?: unknown; required?: unknown } {
  return readFixture().components?.schemas?.[SCHEMAS[table]] ?? {}
}

function propertiesOf(table: TableKey): Record<string, Property> {
  return (schemaOf(table).properties ?? {}) as Record<string, Property>
}

const TYPE_OF_KIND: Record<MemberKind, string> = {
  text: "string",
  time: "string",
  choice: "string",
  list: "array",
  switch: "boolean",
}

function typeOf(property: Property): string {
  const types = Array.isArray(property.type) ? property.type : [property.type]
  return types.find((name) => name !== "null") ?? ""
}

for (const table of Object.keys(TABLE_MEMBERS) as TableKey[]) {
  test(`each member of ${table} is a property of its schema, of the same type, and each property a member`, () => {
    const properties = propertiesOf(table)
    const members = TABLE_MEMBERS[table]
    const keys = members.map((member) => member.key)
    assert.deepEqual(keys.sort(), Object.keys(properties).sort())
    for (const member of members) {
      const property = properties[member.key]
      assert.ok(property, member.key)
      assert.equal(typeOf(property), TYPE_OF_KIND[member.kind], member.key)
      if (member.fallback !== undefined) assert.equal(property.default, member.fallback, member.key)
      if (member.choices)
        assert.deepEqual(
          property.enum?.filter((word) => word !== null),
          member.choices,
          member.key,
        )
    }
  })

  test(`each member that the schema of ${table} requires is required`, () => {
    const required = schemaOf(table).required
    const names = Array.isArray(required) ? required : []
    for (const name of names) {
      assert.equal(TABLE_MEMBERS[table].find((member) => member.key === name)?.required, true, name)
    }
  })
}

test("a rule of who can transfer a zone has its networks, its keys, its pins and its channel, and the schema requires none", () => {
  assert.deepEqual(TABLE_MEMBERS["zones.transfer.allow"], [
    { key: "from", kind: "list" },
    { key: "key", kind: "list" },
    { key: "client_certificate", kind: "list" },
    { key: "encrypted", kind: "switch", fallback: false },
  ])
  assert.equal(schemaOf("zones.transfer.allow").required, undefined)
})

test("isTableKey knows the three tables", () => {
  assert.equal(isTableKey("forward"), true)
  assert.equal(isTableKey("negative_trust_anchor"), true)
  assert.equal(isTableKey("zones.transfer.allow"), true)
  assert.equal(isTableKey("forwarders"), false)
  assert.equal(isTableKey("zones.transfer"), false)
})

test("entryName gives the suffix of a forward and of an anchor, and the networks and keys of a rule", () => {
  assert.equal(entryName("forward", { suffix: "home.lan.", to: ["192.168.1.1"] }), "home.lan.")
  assert.equal(entryName("negative_trust_anchor", { suffix: "broken.example.", until: "x" }), "broken.example.")
  assert.equal(entryName("zones.transfer.allow", { from: ["192.0.2.53", "2001:db8::53"] }), "192.0.2.53, 2001:db8::53")
  assert.equal(entryName("zones.transfer.allow", { from: null }), "")
  // A rule of keys alone goes by its keys.
  assert.equal(
    entryName("zones.transfer.allow", { from: null, key: ["xfr.example", "b.example"] }),
    "xfr.example, b.example",
  )
  // A rule with both goes by its networks and then its keys, so two rules of the same networks
  // and other keys have two names.
  assert.equal(
    entryName("zones.transfer.allow", { from: ["192.0.2.53"], key: ["xfr.example"] }),
    "192.0.2.53, xfr.example",
  )
  assert.notEqual(
    entryName("zones.transfer.allow", { from: ["192.0.2.53"], key: ["a.example"] }),
    entryName("zones.transfer.allow", { from: ["192.0.2.53"], key: ["b.example"] }),
  )
  // A rule of pins goes by its pins after its networks and its keys.
  assert.equal(entryName("zones.transfer.allow", { from: null, key: null, client_certificate: [PIN] }), PIN)
  assert.equal(
    entryName("zones.transfer.allow", { from: ["192.0.2.53"], key: ["xfr.example"], client_certificate: [PIN] }),
    `192.0.2.53, xfr.example, ${PIN}`,
  )
  assert.equal(entryName("forward", {}), "")
})

// A pin of a client certificate: the SHA-256 of its public key, in base64.
const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const OTHER_PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// The inputs of a rule with nothing typed, and the empty-rule error.
const NO_INPUTS = { from: "", key: "", client_certificate: "", encrypted: false }
const NEEDS_ONE = { ok: false, errors: { from: { key: "settings.table.ruleNeedsOne", values: {} } } }

test("a rule takes its networks, its keys and its pins one on each line, and a rule with none gives an error", () => {
  const read = { from: ["192.0.2.53", "198.51.100.0/28"], key: null, client_certificate: null, encrypted: false }
  const inputs = entryInputs("zones.transfer.allow", read)
  assert.deepEqual(inputs, { ...NO_INPUTS, from: "192.0.2.53\n198.51.100.0/28" })
  assert.deepEqual(entryOf("zones.transfer.allow", inputs, read), { ok: true, entry: read })
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, from: " \n " }), NEEDS_ONE)
  assert.deepEqual(entryOf("zones.transfer.allow", NO_INPUTS, read), NEEDS_ONE)
})

test("the switch of TLS or QUIC is never a rule alone", () => {
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, encrypted: true }), NEEDS_ONE)
  const read = { from: ["192.0.2.53"], key: null, client_certificate: null, encrypted: true }
  assert.deepEqual(
    entryOf("zones.transfer.allow", { ...entryInputs("zones.transfer.allow", read), from: "" }, read),
    NEEDS_ONE,
  )
})

test("a rule of pins alone is a rule, and sends no from", () => {
  // As GET /api/server reads it, with null for the conditions that it does not name.
  const read = { from: null, key: null, client_certificate: [PIN], encrypted: false }
  const inputs = entryInputs("zones.transfer.allow", read)
  assert.deepEqual(inputs, { ...NO_INPUTS, client_certificate: PIN })
  assert.deepEqual(entryOf("zones.transfer.allow", inputs, read), { ok: true, entry: read })
  // A new rule of two pins holds the pins alone: no from, no key and no encrypted.
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, client_certificate: ` ${PIN} \n\n ${OTHER_PIN}` }), {
    ok: true,
    entry: { client_certificate: [PIN, OTHER_PIN] },
  })
})

test("the switch of TLS or QUIC sends true, and false only where the rule held it", () => {
  // A new rule that asks for TLS or QUIC.
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, from: "192.0.2.53", encrypted: true }), {
    ok: true,
    entry: { from: ["192.0.2.53"], encrypted: true },
  })
  // A new rule that does not leaves the member out, as the server writes it.
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, from: "192.0.2.53" }), {
    ok: true,
    entry: { from: ["192.0.2.53"] },
  })
  // The read says encrypted always. A switch turned off sends false, which the server takes.
  const read = { from: ["192.0.2.53"], key: null, client_certificate: null, encrypted: true }
  const inputs = entryInputs("zones.transfer.allow", read)
  assert.equal(inputs.encrypted, true)
  assert.deepEqual(entryOf("zones.transfer.allow", { ...inputs, encrypted: false }, read), {
    ok: true,
    entry: { ...read, encrypted: false },
  })
  // Pins added to a read rule replace its null.
  assert.deepEqual(entryOf("zones.transfer.allow", { ...inputs, client_certificate: PIN }, read), {
    ok: true,
    entry: { ...read, client_certificate: [PIN] },
  })
})

test("a rule of a key alone, as GET /api/server reads it, stays the same through the dialog", () => {
  const read = { from: null, key: ["xfr.example"] }
  const inputs = entryInputs("zones.transfer.allow", read)
  assert.deepEqual(inputs, { ...NO_INPUTS, key: "xfr.example" })
  // The networks stay null, so the entry equals the read and the server
  // writes no `from`.
  assert.deepEqual(entryOf("zones.transfer.allow", inputs, read), { ok: true, entry: read })
  // A new rule of a key alone sends no `from`.
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, key: " xfr.example \n b.example" }), {
    ok: true,
    entry: { key: ["xfr.example", "b.example"] },
  })
  // A rule with both keeps both.
  assert.deepEqual(entryOf("zones.transfer.allow", { ...NO_INPUTS, from: "192.0.2.53", key: "xfr.example" }, read), {
    ok: true,
    entry: { from: ["192.0.2.53"], key: ["xfr.example"] },
  })
})

test("ruleWords gives one phrase for each condition of a rule, the first one as its form asks", () => {
  assert.deepEqual(ruleWords({ from: ["192.0.2.53", "2001:db8::53"] }), [
    { key: "settings.table.ruleFrom", values: { networks: "192.0.2.53, 2001:db8::53" } },
  ])
  for (const rule of [{ key: ["xfr.example"] }, { from: null, key: ["xfr.example"], encrypted: false }]) {
    assert.deepEqual(ruleWords(rule), [{ key: "settings.table.ruleKey", values: { keys: "xfr.example", count: 1 } }])
  }
  assert.deepEqual(ruleWords({ from: ["198.51.100.0/28"], key: ["a.example", "b.example"] }, "the"), [
    { key: "settings.table.theRule", values: { networks: "198.51.100.0/28" } },
    { key: "settings.table.ruleAndKey", values: { keys: "a.example, b.example", count: 2 } },
  ])
  assert.deepEqual(ruleWords({ from: ["192.0.2.53"], key: null }, "the"), [
    { key: "settings.table.theRule", values: { networks: "192.0.2.53" } },
  ])
})

test("ruleWords names the pins of a rule and its channel, after its networks and its keys", () => {
  // A rule of pins alone goes by its pins, in each form.
  const pins = { from: null, key: null, client_certificate: [PIN, OTHER_PIN], encrypted: false }
  const both = `${PIN}, ${OTHER_PIN}`
  assert.deepEqual(ruleWords(pins), [{ key: "settings.table.rulePin", values: { pins: both, count: 2 } }])
  assert.deepEqual(ruleWords(pins, "the"), [{ key: "settings.table.theRulePin", values: { pins: both, count: 2 } }])
  assert.deepEqual(ruleWords(pins, "edit"), [{ key: "settings.table.editRulePin", values: { pins: both, count: 2 } }])
  // Each condition in the order of the rule, then the channel.
  const all = { from: ["192.0.2.53"], key: ["xfr.example"], client_certificate: [PIN], encrypted: true }
  assert.deepEqual(ruleWords(all), [
    { key: "settings.table.ruleFrom", values: { networks: "192.0.2.53" } },
    { key: "settings.table.ruleAndKey", values: { keys: "xfr.example", count: 1 } },
    { key: "settings.table.ruleAndPin", values: { pins: PIN, count: 1 } },
    { key: "settings.table.ruleEncrypted", values: {} },
  ])
  assert.deepEqual(ruleWords({ key: ["xfr.example"], client_certificate: [PIN] }, "the"), [
    { key: "settings.table.theRuleKey", values: { keys: "xfr.example", count: 1 } },
    { key: "settings.table.ruleAndPin", values: { pins: PIN, count: 1 } },
  ])
  // An encrypted rule differs from the same rule over any channel.
  assert.notDeepEqual(ruleWords({ ...all, encrypted: false }), ruleWords(all))
})

test("entryTitle names a rule by its conditions, and a forward by its suffix", () => {
  assert.deepEqual(entryTitle("zones.transfer.allow", { from: ["192.0.2.53"], key: null }), [
    { key: "settings.table.editTitle.zones.transfer.allow", values: { networks: "192.0.2.53" } },
  ])
  assert.deepEqual(entryTitle("zones.transfer.allow", { from: null, key: ["xfr.example"] }), [
    { key: "settings.table.editRuleKey", values: { keys: "xfr.example", count: 1 } },
  ])
  assert.deepEqual(
    entryTitle("zones.transfer.allow", { from: ["192.0.2.53"], key: ["a.example", "b.example"], encrypted: true }),
    [
      { key: "settings.table.editTitle.zones.transfer.allow", values: { networks: "192.0.2.53" } },
      { key: "settings.table.ruleAndKey", values: { keys: "a.example, b.example", count: 2 } },
      { key: "settings.table.ruleEncrypted", values: {} },
    ],
  )
  assert.deepEqual(entryTitle("forward", { suffix: "home.lan." }), [
    { key: "settings.table.editTitle.forward", values: { suffix: "home.lan." } },
  ])
})

test("entriesOf keeps the objects of a list", () => {
  assert.deepEqual(entriesOf([{ suffix: "a" }, 1, null, ["x"]]), [{ suffix: "a" }])
  assert.deepEqual(entriesOf(null), [])
})

test("entryInputs of a new forward gives the defaults of the server", () => {
  assert.deepEqual(entryInputs("forward"), {
    suffix: "",
    to: "",
    dnssec: "validate",
    note: "",
    rebind_protection: true,
  })
})

test("entryInputs of a forward joins its destinations with a line break", () => {
  const entry = { suffix: "home.lan", to: ["192.168.1.1", "192.168.1.2:5353"], rebind_protection: false }
  assert.deepEqual(entryInputs("forward", entry), {
    suffix: "home.lan",
    to: "192.168.1.1\n192.168.1.2:5353",
    dnssec: "validate",
    note: "",
    rebind_protection: false,
  })
})

test("entryOf of a new forward leaves out the members at the value of the server", () => {
  const inputs = { ...entryInputs("forward"), suffix: " home.lan ", to: "192.168.1.1\n\n 10.0.0.1 " }
  assert.deepEqual(entryOf("forward", inputs), {
    ok: true,
    entry: { suffix: "home.lan", to: ["192.168.1.1", "10.0.0.1"] },
  })
})

test("entryOf keeps a member that the entry held, and one that the console does not know", () => {
  const before = { suffix: "home.lan", to: ["192.168.1.1"], dnssec: "validate", later: 1 }
  const built = entryOf("forward", entryInputs("forward", before), before)
  assert.deepEqual(built, { ok: true, entry: before })
})

test("a rule of zones.transfer.allow keeps encrypted and client_certificate as it came", () => {
  const before = { from: ["192.0.2.0/24"], encrypted: true, client_certificate: [PIN] }
  const built = entryOf("zones.transfer.allow", entryInputs("zones.transfer.allow", before), before)
  assert.deepEqual(built, { ok: true, entry: before })
})

test("entryOf takes out a member that the user emptied", () => {
  const before = { suffix: "home.lan", to: ["192.168.1.1"], dnssec: "insecure", note: "router zone" }
  const built = entryOf("forward", { ...entryInputs("forward", before), note: "" }, before)
  assert.deepEqual(built, { ok: true, entry: { suffix: "home.lan", to: ["192.168.1.1"], dnssec: "insecure" } })
})

test("entryOf gives an error for each required member that is empty", () => {
  assert.deepEqual(entryOf("forward", entryInputs("forward")), {
    ok: false,
    errors: {
      suffix: { key: "settings.table.required", values: {} },
      to: { key: "settings.table.required", values: {} },
    },
  })
})

test("an anchor takes its end as a time of the browser and gives it in UTC", () => {
  withZone("UTC", () => {
    const before = { suffix: "broken.example", until: "2026-10-25T18:00:00Z" }
    assert.equal(entryInputs("negative_trust_anchor", before).until, "2026-10-25T18:00")
    const inputs = { ...entryInputs("negative_trust_anchor"), suffix: "broken.example", until: "2026-10-26T09:30" }
    assert.deepEqual(entryOf("negative_trust_anchor", inputs), {
      ok: true,
      entry: { suffix: "broken.example", until: "2026-10-26T09:30:00Z" },
    })
  })
})

test("entrySummary says where a forward goes, and when an anchor ends", () => {
  assert.deepEqual(entrySummary("forward", { suffix: "a", to: ["192.168.1.1", "10.0.0.1"] }), {
    key: "settings.table.forwardTo",
    values: { to: "192.168.1.1, 10.0.0.1" },
  })
  assert.deepEqual(entrySummary("forward", { suffix: "a", to: ["192.168.1.1"], dnssec: "insecure" }), {
    key: "settings.table.forwardInsecure",
    values: { to: "192.168.1.1" },
  })
  withZone("UTC", () => {
    assert.deepEqual(entrySummary("negative_trust_anchor", { suffix: "b", until: "2026-10-25T18:00:00Z" }), {
      key: "settings.table.until",
      values: { time: "2026-10-25 18:00" },
    })
  })
  assert.deepEqual(entrySummary("negative_trust_anchor", { suffix: "b" }), {
    key: "settings.table.untilUnknown",
    values: {},
  })
  assert.equal(entrySummary("zones.transfer.allow", { from: ["192.0.2.53"] }), null)
})

test("entryOf of an entry as the server reads it, with no change, gives the same entry", () => {
  const read = {
    suffix: "home.lan.",
    to: ["192.168.1.1:53"],
    dnssec: "validate",
    note: null,
    rebind_protection: true,
  }
  assert.deepEqual(entryOf("forward", entryInputs("forward", read), read), { ok: true, entry: read })
})

test("entryOf keeps the end of an anchor as it came when the instant is the same", () => {
  withZone("UTC", () => {
    const read = { suffix: "broken.example.", until: "2026-10-25T18:00:30Z", note: null, probe: true }
    const inputs = entryInputs("negative_trust_anchor", read)
    assert.equal(inputs.until, "2026-10-25T18:00:30")
    assert.deepEqual(entryOf("negative_trust_anchor", inputs, read), { ok: true, entry: read })
    const changed = { ...inputs, until: "2026-10-25T19:00" }
    assert.deepEqual(entryOf("negative_trust_anchor", changed, read), {
      ok: true,
      entry: { ...read, until: "2026-10-25T19:00:00Z" },
    })
  })
})

test("an end that is not a time gives an empty input, and the required error", () => {
  const read = { suffix: "broken.example.", until: "soon" }
  const inputs = entryInputs("negative_trust_anchor", read)
  assert.equal(inputs.until, "")
  assert.deepEqual(entryOf("negative_trust_anchor", inputs, read), {
    ok: false,
    errors: { until: { key: "settings.table.required", values: {} } },
  })
})

test("the entry form asks before a close only after a change that Done would send", () => {
  const entry = { suffix: "home.lan", to: ["192.0.2.1"], dnssec: "insecure", note: "router" }
  const opened = entryInputs("forward", entry)
  assert.equal(entryEdited("forward", opened, entryInputs("forward", entry)), false)
  assert.equal(entryEdited("forward", opened, { ...opened, dnssec: "validate" }), true)
  assert.equal(entryEdited("forward", opened, { ...opened, to: "192.0.2.1\n192.0.2.2" }), true)
  assert.equal(entryEdited("forward", opened, { ...opened, rebind_protection: false }), true)
  // A note typed while the forward was insecure, and then hidden by a
  // switch back to validate, is not sent, so it is no change.
  const validated = entryInputs("forward", { suffix: "home.lan", to: ["192.0.2.1"], dnssec: "validate" })
  assert.equal(hidesNote("forward", validated), true)
  assert.equal(entryEdited("forward", validated, { ...validated, note: "router" }), false)
  assert.equal(entryEdited("forward", validated, { ...validated, dnssec: "insecure", note: "router" }), true)
  // The note of another table always counts.
  const anchor = entryInputs("negative_trust_anchor", { suffix: "lab.example", until: "2026-10-25T18:00:00Z" })
  assert.equal(hidesNote("negative_trust_anchor", anchor), false)
  assert.equal(entryEdited("negative_trust_anchor", anchor, { ...anchor, note: "lab" }), true)
  // A new entry with nothing typed holds no change.
  const fresh = entryInputs("zones.transfer.allow")
  assert.deepEqual(fresh, NO_INPUTS)
  assert.equal(entryEdited("zones.transfer.allow", fresh, { ...fresh }), false)
  assert.equal(entryEdited("zones.transfer.allow", fresh, { ...fresh, from: "192.0.2.53" }), true)
  assert.equal(entryEdited("zones.transfer.allow", fresh, { ...fresh, client_certificate: PIN }), true)
  assert.equal(entryEdited("zones.transfer.allow", fresh, { ...fresh, encrypted: true }), true)
})
