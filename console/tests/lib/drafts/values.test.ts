import assert from "node:assert/strict"
import { test } from "node:test"

import { FIELDS, type Field, fieldsOf, type SettingsFile } from "../../../lib/drafts/fields.ts"
import { type RuleBook, rulesOf, withRules } from "../../../lib/drafts/rules.ts"
import {
  canReset,
  flatten,
  inheritedPhrase,
  type Input,
  inputOf,
  resetLine,
  reviewField,
  sameSetting,
  sameValue,
  setBoxes,
  setWords,
  shownInput,
  showsNotSet,
  toggleWord,
  valueOf,
  valueShape,
} from "../../../lib/drafts/values.ts"
import { readFixture } from "../../helpers.ts"

function field(key: string): Field {
  const found = FIELDS.find((entry) => entry.key === key)
  assert.ok(found, `no field ${key}`)
  return found
}

const ZONES = {
  default_ttl: 3600,
  expire: 1209600,
  minimum: 300,
  name_server: null,
  query_from: ["192.0.2.1"],
  refresh: 3600,
  responsible: "hostmaster",
  retry: 900,
  serial: "increment",
  soa_ttl: 3600,
}

test("flatten turns each member of zones into a dotted key and keeps the other keys", () => {
  const flat = flatten({ max_retries: 2, forwarders: ["1.1.1.1"], root_hints: null, zones: ZONES })
  const zoneKeys = Object.keys(flat).filter((key) => key.startsWith("zones."))
  assert.equal(zoneKeys.length, 10)
  assert.equal(flat["zones.retry"], 900)
  assert.equal(flat["zones.name_server"], null)
  assert.deepEqual(flat["zones.query_from"], ["192.0.2.1"])
  assert.equal("zones" in flat, false)
  assert.equal(flat.max_retries, 2)
  assert.deepEqual(flat.forwarders, ["1.1.1.1"])
  assert.equal(flat.root_hints, null)
})

test("flatten gives the rules of zones.transfer as zones.transfer.allow", () => {
  const rules = [{ from: ["192.0.2.53", "2001:db8::53"] }, { from: ["198.51.100.0/28"] }]
  const flat = flatten({ zones: { ...ZONES, transfer: { allow: rules } } })
  assert.deepEqual(flat["zones.transfer.allow"], rules)
  assert.equal("zones.transfer" in flat, false)
})

test("flatten gives an empty list of rules for a null transfer and a null list", () => {
  for (const transfer of [null, { allow: null }]) {
    const flat = flatten({ zones: { ...ZONES, transfer } })
    assert.deepEqual(flat["zones.transfer.allow"], [], JSON.stringify(transfer))
    assert.equal("zones.transfer" in flat, false)
  }
})

test("flatten keeps a member of transfer that the console does not know, one level deeper", () => {
  const flat = flatten({ zones: { ...ZONES, transfer: { allow: [], later: true } } })
  assert.equal(flat["zones.transfer.later"], true)
  assert.deepEqual(flat["zones.transfer.allow"], [])
})

test("flatten turns the audit table into audit.keep_days, and drops a null one", () => {
  assert.deepEqual(flatten({ audit: { keep_days: 90 }, log_level: "info" }), {
    "audit.keep_days": 90,
    log_level: "info",
  })
  assert.deepEqual(flatten({ audit: null }), {})
})

test("flatten drops a null zones and keeps the rest", () => {
  assert.deepEqual(flatten({ zones: null, log_level: "info" }), { log_level: "info" })
})

test("a switch gives a boolean, both ways", () => {
  const local = field("local_zones")
  assert.equal(inputOf(local, true), true)
  assert.equal(inputOf(local, false), false)
  assert.equal(inputOf(local, null), false)
  assert.deepEqual(valueOf(local, true), { ok: true, value: true })
  assert.deepEqual(valueOf(local, false), { ok: true, value: false })
})

test("a whole number gives its text, both ways", () => {
  const retries = field("max_retries")
  assert.equal(inputOf(retries, 4), "4")
  assert.equal(inputOf(retries, null), "")
  assert.deepEqual(valueOf(retries, "4"), { ok: true, value: 4 })
  assert.deepEqual(valueOf(retries, " 12 "), { ok: true, value: 12 })
  assert.deepEqual(valueOf(retries, "-3"), { ok: true, value: -3 })
})

test("a text and a choice keep the text as it is", () => {
  const responsible = field("zones.responsible")
  assert.equal(inputOf(responsible, "hostmaster"), "hostmaster")
  assert.equal(inputOf(responsible, null), "")
  assert.deepEqual(valueOf(responsible, "dns admin"), { ok: true, value: "dns admin" })
  const level = field("log_level")
  assert.equal(inputOf(level, "debug"), "debug")
  assert.equal(inputOf(level, null), "")
  assert.deepEqual(valueOf(level, "debug"), { ok: true, value: "debug" })
})

test("a list joins its entries with a line break, both ways", () => {
  const forwarders = field("forwarders")
  assert.equal(inputOf(forwarders, ["1.1.1.1", "9.9.9.9"]), "1.1.1.1\n9.9.9.9")
  assert.equal(inputOf(forwarders, null), "")
  assert.equal(inputOf(forwarders, []), "")
  assert.deepEqual(valueOf(forwarders, "1.1.1.1\n9.9.9.9"), { ok: true, value: ["1.1.1.1", "9.9.9.9"] })
  assert.deepEqual(valueOf(forwarders, ""), { ok: true, value: [] })
})

test("ports joins numbers and ranges with a line break, both ways", () => {
  const ports = field("exclude_ports")
  assert.equal(inputOf(ports, [53, "8000-8100"]), "53\n8000-8100")
  assert.equal(inputOf(ports, null), "")
  assert.deepEqual(valueOf(ports, "53\n8000-8100"), { ok: true, value: [53, "8000-8100"] })
})

test("a table keeps its entries as JSON text, both ways", () => {
  const forward = field("forward")
  const entries = [{ suffix: "home.lan", to: ["192.0.2.1"] }]
  assert.equal(inputOf(forward, entries), JSON.stringify(entries))
  assert.equal(inputOf(forward, null), "[]")
  assert.deepEqual(valueOf(forward, JSON.stringify(entries)), { ok: true, value: entries })
  assert.deepEqual(valueOf(forward, "not json"), { ok: true, value: [] })
  assert.deepEqual(valueOf(forward, '[1, "x", {"suffix": "a"}]'), { ok: true, value: [{ suffix: "a" }] })
})

test("an access list keeps its rows as JSON text, and writes ! before a deny row", () => {
  const list = field("allow_recursion")
  const rows = [
    { deny: false, entry: "10.0.0.0/8" },
    { deny: true, entry: "10.1.0.0/16" },
  ]
  assert.equal(inputOf(list, ["10.0.0.0/8", "!10.1.0.0/16"]), JSON.stringify(rows))
  assert.equal(inputOf(list, null), "[]")
  assert.deepEqual(valueOf(list, JSON.stringify([...rows, { deny: true, entry: "" }])), {
    ok: true,
    value: ["10.0.0.0/8", "!10.1.0.0/16"],
  })
  assert.deepEqual(valueOf(list, JSON.stringify([{ deny: false, entry: "!10.1.0.0/16" }])), {
    ok: false,
    problem: { key: "settings.access.bang", values: {} },
  })
})

test("two access lists with the same entries in another order are two values", () => {
  assert.equal(sameValue(["10.0.0.0/8", "!10.1.0.0/16"], ["10.0.0.0/8", "!10.1.0.0/16"]), true)
  assert.equal(sameValue(["10.0.0.0/8", "!10.1.0.0/16"], ["!10.1.0.0/16", "10.0.0.0/8"]), false)
  assert.equal(sameValue(["10.1.0.0/16"], ["!10.1.0.0/16"]), false)
})

test("a whole field refuses text that is not a whole number", () => {
  const retries = field("max_retries")
  const problem = { ok: false, problem: { key: "settings.wholeNumber", values: {} } }
  assert.deepEqual(valueOf(retries, "12a"), problem)
  assert.deepEqual(valueOf(retries, "1.5"), problem)
  assert.deepEqual(valueOf(retries, ""), problem)
  assert.deepEqual(valueOf(retries, "-"), problem)
})

test("a whole field refuses a number too large to send exactly", () => {
  const retries = field("max_retries")
  const problem = { ok: false, problem: { key: "settings.wholeTooLarge", values: {} } }
  assert.deepEqual(valueOf(retries, "9007199254740991"), { ok: true, value: Number.MAX_SAFE_INTEGER })
  assert.deepEqual(valueOf(retries, "9007199254740993"), problem)
  assert.deepEqual(valueOf(retries, "-9007199254740993"), problem)
})

test("a list drops blank lines and trims each entry", () => {
  const forwarders = field("forwarders")
  assert.deepEqual(valueOf(forwarders, "\n 1.1.1.1 \n\n   \n9.9.9.9\r\n"), {
    ok: true,
    value: ["1.1.1.1", "9.9.9.9"],
  })
})

test("ports reads 8000-8100 as text and 53 as a number", () => {
  const ports = field("exclude_ports")
  assert.deepEqual(valueOf(ports, "8000-8100"), { ok: true, value: ["8000-8100"] })
  assert.deepEqual(valueOf(ports, "53"), { ok: true, value: [53] })
  assert.deepEqual(valueOf(ports, " 53 \n\n8000-8100\n"), { ok: true, value: [53, "8000-8100"] })
})

test("sameValue compares lists entry by entry, in order", () => {
  assert.equal(sameValue(["1.1.1.1", "9.9.9.9"], ["1.1.1.1", "9.9.9.9"]), true)
  assert.equal(sameValue(["1.1.1.1", "9.9.9.9"], ["9.9.9.9", "1.1.1.1"]), false)
  assert.equal(sameValue(["1.1.1.1"], ["1.1.1.1", "9.9.9.9"]), false)
  assert.equal(sameValue([53, "8000-8100"], [53, "8000-8100"]), true)
})

test("sameValue tells a number from its text", () => {
  assert.equal(sameValue(53, "53"), false)
  assert.equal(sameValue([53], ["53"]), false)
  assert.equal(sameValue(53, 53), true)
})

test("sameValue compares null, booleans and tables", () => {
  assert.equal(sameValue(null, null), true)
  assert.equal(sameValue(null, ""), false)
  assert.equal(sameValue(true, true), true)
  assert.equal(sameValue(true, false), false)
  assert.equal(sameValue([{ zone: "lan", to: ["192.0.2.1"] }], [{ zone: "lan", to: ["192.0.2.1"] }]), true)
  assert.equal(sameValue([{ zone: "lan" }], [{ zone: "lan", to: [] }]), false)
})

test("a value shows no value, an empty list and an empty text as not set", () => {
  assert.deepEqual(valueShape(null), { kind: "notSet" })
  assert.deepEqual(valueShape(undefined), { kind: "notSet" })
  assert.deepEqual(valueShape([]), { kind: "notSet" })
  assert.deepEqual(valueShape(""), { kind: "notSet" })
  assert.deepEqual(valueShape(true), { kind: "switch", on: true })
  assert.deepEqual(valueShape(false), { kind: "switch", on: false })
  assert.deepEqual(valueShape(["1.1.1.1", 53]), { kind: "list", entries: ["1.1.1.1", "53"] })
  assert.deepEqual(valueShape("127.0.0.1:9100"), { kind: "text", text: "127.0.0.1:9100" })
  assert.deepEqual(valueShape(0), { kind: "text", text: "0" })
})

const RULES: Record<SettingsFile, RuleBook> = {
  server: rulesOf(readFixture(), "server"),
  node: rulesOf(readFixture(), "node"),
  blocking: rulesOf(readFixture(), "blocking"),
}

function ruled(key: string): Field {
  const field = FIELDS.find((entry) => entry.key === key)
  assert.ok(field, key)
  return withRules(field, RULES[field.file])
}

test("valueOf of null is null, which puts the setting back to its default", () => {
  assert.deepEqual(valueOf(ruled("max_retries"), null), { ok: true, value: null })
  assert.deepEqual(valueOf(ruled("hedge"), null), { ok: true, value: null })
})

// The schema gives audit.keep_days no default, so the form cannot show the number of the server.
test("canReset gives no button for a default that the schema does not say, until it says one", () => {
  const field = ruled("audit.keep_days")
  assert.equal(canReset(field, 90), false)
  assert.equal(canReset({ ...field, initial: 365 }, 90), true)
  assert.equal(canReset({ ...field, initial: 365 }, 365), false)
})

test("canReset offers the default only for a value that differs from it", () => {
  assert.equal(canReset(ruled("max_retries"), 4), true)
  assert.equal(canReset(ruled("max_retries"), 2), false)
  assert.equal(canReset(ruled("hedge"), false), true)
  assert.equal(canReset(ruled("hedge"), true), false)
  // The switch Blocking goes back to its default by the switch.
  assert.equal(canReset(ruled("enabled"), false), false)
  assert.equal(canReset(ruled("listen"), ["0.0.0.0:53"]), true)
  assert.equal(canReset(ruled("listen"), ["127.0.0.1:5300"]), false)
})

test("canReset of a setting with no default needs a value that is not empty", () => {
  assert.equal(canReset(ruled("name"), "dns1"), true)
  assert.equal(canReset(ruled("name"), null), false)
  assert.equal(canReset(ruled("name"), ""), false)
})

test("canReset of ns_ttl of [zones] offers to take a set lifetime out, and nothing while it is not set", () => {
  assert.equal(canReset(ruled("zones.ns_ttl"), 86400), true)
  assert.equal(canReset(ruled("zones.ns_ttl"), 0), true)
  assert.equal(canReset(ruled("zones.ns_ttl"), null), false)
  assert.equal(shownInput(ruled("zones.ns_ttl"), null), "")
})

test("showsNotSet marks a value that the file leaves out, and a reset of a field with no default", () => {
  assert.equal(showsNotSet(ruled("zones.ns_ttl"), null, ""), true)
  assert.equal(showsNotSet(ruled("zones.ns_ttl"), 86400, "86400"), false)
  assert.equal(showsNotSet(ruled("zones.ns_ttl"), 86400, null), true)
  assert.equal(showsNotSet(ruled("name"), "dns1", null), true)
  // A reset of a field with a default shows that default, not "Not set".
  assert.equal(showsNotSet(ruled("max_retries"), 4, null), false)
  assert.equal(showsNotSet(ruled("max_retries"), 4, "4"), false)
})

test("resetLine says that a field with no default goes back to not set", () => {
  assert.equal(resetLine(ruled("zones.ns_ttl")), "settings.goesToNotSet")
  assert.equal(resetLine(ruled("name")), "settings.goesToNotSet")
  assert.equal(resetLine(ruled("max_retries")), "settings.goesToDefault")
  assert.equal(resetLine(ruled("hedge")), "settings.goesToDefault")
})

test("canReset gives false with no rules, for a read-only field and for a table", () => {
  const plain = FIELDS.find((entry) => entry.key === "max_retries")
  assert.ok(plain)
  assert.equal(canReset(plain, 4), false)
  assert.equal(canReset(ruled("api_listen"), ["127.0.0.1:8453"]), false)
  assert.equal(canReset(ruled("forward"), [{ name: "corp." }]), false)
})

test("shownInput shows the default for a null input, and the input otherwise", () => {
  assert.equal(shownInput(ruled("max_retries"), null), "2")
  assert.equal(shownInput(ruled("hedge"), null), true)
  assert.equal(shownInput(ruled("listen"), null), "127.0.0.1:5300")
  assert.equal(shownInput(ruled("name"), null), "")
  assert.equal(shownInput(ruled("max_retries"), "7"), "7")
})

test("valueShape gives an entry of a list of tables as its suffix and where it goes or when it ends", () => {
  assert.deepEqual(
    valueShape([
      { suffix: "home.lan", to: ["192.168.1.1", "10.0.0.1"] },
      { suffix: "broken.example", until: "2026-10-25T18:00:00Z" },
      { suffix: "bare.lan" },
    ]),
    {
      kind: "list",
      entries: ["home.lan: 192.168.1.1, 10.0.0.1", "broken.example: 2026-10-25T18:00:00Z", "bare.lan"],
    },
  )
})

test("valueShape with the field gives the words of each rule of who can transfer a zone", () => {
  const rules = field("zones.transfer.allow")
  assert.deepEqual(valueShape([{ from: ["192.0.2.53", "2001:db8::53"] }, { from: ["198.51.100.0/28"] }], rules), {
    kind: "rules",
    rules: [
      [{ key: "settings.table.theRule", values: { networks: "192.0.2.53, 2001:db8::53" } }],
      [{ key: "settings.table.theRule", values: { networks: "198.51.100.0/28" } }],
    ],
  })
  // GET /api/server gives a member that the file leaves out as null, and always says encrypted.
  const pin = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
  const keyed = [
    { from: null, key: ["xfr.example"], client_certificate: null, encrypted: false },
    { from: ["192.0.2.53"], key: ["a.example", "b.example"], client_certificate: null, encrypted: false },
    { from: null, key: null, client_certificate: [pin], encrypted: true },
  ]
  assert.deepEqual(valueShape(keyed, rules), {
    kind: "rules",
    rules: [
      [{ key: "settings.table.theRuleKey", values: { keys: "xfr.example", count: 1 } }],
      [
        { key: "settings.table.theRule", values: { networks: "192.0.2.53" } },
        { key: "settings.table.ruleAndKey", values: { keys: "a.example, b.example", count: 2 } },
      ],
      [
        { key: "settings.table.theRulePin", values: { pins: pin, count: 1 } },
        { key: "settings.table.ruleEncrypted", values: {} },
      ],
    ],
  })
  assert.deepEqual(valueShape([], rules), { kind: "nobody" })
  // Without the field, or for another table, the value shows as before.
  assert.deepEqual(valueShape([]), { kind: "notSet" })
  assert.deepEqual(valueShape([], field("forward")), { kind: "notSet" })
  assert.deepEqual(valueShape(null, rules), { kind: "notSet" })
})

test("valueShape with an access list gives the line of each entry", () => {
  const list = field("encrypted_allow_recursion")
  assert.deepEqual(valueShape(["10.0.0.0/8", "!10.1.0.0/16"], list), {
    kind: "access",
    lines: [
      { key: "settings.access.line.allow", values: { entry: "10.0.0.0/8" } },
      { key: "settings.access.line.deny", values: { entry: "10.1.0.0/16" } },
    ],
  })
  // An empty list lets nobody resolve, which is not "Not set".
  assert.deepEqual(valueShape([], list), {
    kind: "noEntry",
    phrase: { key: "settings.access.nobody.encrypted_allow_recursion", values: {} },
  })
  assert.deepEqual(valueShape(null, list), { kind: "notSet" })
  // Without the field, an entry shows as the server holds it.
  assert.deepEqual(valueShape(["!10.1.0.0/16"]), { kind: "list", entries: ["!10.1.0.0/16"] })
})

test("canReset offers the default of an access list that differs from it", () => {
  const list = ruled("allow_recursion")
  assert.equal(canReset(list, list.initial), false)
  assert.equal(canReset(list, ["10.0.0.0/8", "!10.1.0.0/16"]), true)
  assert.equal(String(shownInput(list, null)).includes('"entry":"192.168.0.0/16"'), true)
})

// A set of closed words, outbound_proxy_for.
// The input is the picked
// words in the order of the schema, one on each line, and the value is that
// list.
test("a set gives its words in the order of the schema, both ways", () => {
  const set = ruled("outbound_proxy_for")
  assert.equal(inputOf(set, ["updates", "blocklists"]), "blocklists\nupdates")
  assert.equal(inputOf(set, []), "")
  assert.equal(inputOf(set, null), "")
  assert.deepEqual(valueOf(set, "forwarders\nacme"), { ok: true, value: ["acme", "forwarders"] })
  assert.deepEqual(valueOf(set, ""), { ok: true, value: [] })
  assert.deepEqual(valueOf(set, " acme \n\nacme\n"), { ok: true, value: ["acme"] })
})

test("a set keeps a word that the schema does not list, after the words of the schema", () => {
  const set = ruled("outbound_proxy_for")
  assert.deepEqual(setWords(set, ["mail", "acme", "dhcp", "mail"]), ["acme", "mail", "dhcp"])
  assert.equal(inputOf(set, ["mail", "acme"]), "acme\nmail")
  assert.deepEqual(valueOf(set, "mail\nacme"), { ok: true, value: ["acme", "mail"] })
  assert.deepEqual(setBoxes(set, ["mail"], "acme\ndhcp"), [
    "blocklists",
    "acme",
    "updates",
    "forwarders",
    "mail",
    "dhcp",
  ])
  assert.deepEqual(setBoxes(set, null, ""), ["blocklists", "acme", "updates", "forwarders"])
})

test("a click on a box puts its word in or takes it out, in the order of the schema", () => {
  const set = ruled("outbound_proxy_for")
  assert.equal(toggleWord(set, "updates", "blocklists", true), "blocklists\nupdates")
  assert.equal(toggleWord(set, "blocklists\nupdates", "blocklists", false), "updates")
  assert.equal(toggleWord(set, "acme", "acme", true), "acme")
  assert.equal(toggleWord(set, "acme", "acme", false), "")
  assert.equal(toggleWord(set, "acme\nmail", "mail", false), "acme")
})

test("two sets with the same words in another order are one value", () => {
  const set = ruled("outbound_proxy_for")
  assert.equal(sameSetting(set, ["acme", "blocklists"], ["blocklists", "acme"]), true)
  assert.equal(sameSetting(set, ["acme"], ["acme", "updates"]), false)
  assert.equal(sameSetting(set, [], null), false)
  // A list keeps its order, as sameValue does.
  assert.equal(sameSetting(ruled("outbound_proxy_bypass"), ["lan", "home"], ["home", "lan"]), false)
  assert.equal(canReset(set, ["updates", "acme", "blocklists"]), false)
  assert.equal(canReset(set, ["acme"]), true)
  assert.equal(shownInput(set, null), "blocklists\nacme\nupdates")
})

test("valueShape with a set gives its words in the order of the schema, and an empty set no word", () => {
  const set = ruled("outbound_proxy_for")
  const names = "settingsFields.node.outbound_proxy_for.choices"
  assert.deepEqual(valueShape(["forwarders", "acme"], set), { kind: "set", words: ["acme", "forwarders"], names })
  assert.deepEqual(valueShape([], set), { kind: "set", words: [], names })
  assert.deepEqual(valueShape(null, set), { kind: "notSet" })
})

// The review takes the field of a set with its rules, so the old value,
// which the server can hold in another order, shows in the order of the
// schema, as the new value does.
test("reviewField gives the ruled field of a worded kind, and the old value of a set in the order of the schema", () => {
  const fields = FIELDS.filter((entry) => entry.file === "node").map((entry) => withRules(entry, RULES.node))
  const set = reviewField(fields, "outbound_proxy_for")
  assert.equal(set?.kind, "set")
  assert.deepEqual(valueShape(["updates", "acme", "blocklists"], set), {
    kind: "set",
    words: ["blocklists", "acme", "updates"],
    names: "settingsFields.node.outbound_proxy_for.choices",
  })
  assert.equal(reviewField(fields, "allow_recursion")?.kind, "access")
  assert.equal(reviewField(fieldsOf("server"), "zones.notify_key")?.kind, "sharedKey")
  assert.equal(reviewField(fields, "udp_workers"), undefined)
  assert.equal(reviewField(fields, "outbound_proxy_bypass"), undefined)
})

// The value that another setting gives: a field with `inherits` and no
// value names the value of the other field, as its input shows it in
// the draft.
const SERVER_FIELDS = FIELDS.filter((entry) => entry.file === "server").map((entry) => withRules(entry, RULES.server))
const READ = { forwarder_timeout_ms: null, forwarder_retries: null, upstream_timeout_ms: 800, max_retries: 2 }

function inherited(key: string, edits: Record<string, Input> = {}, base: Record<string, unknown> = READ) {
  return inheritedPhrase(ruled(key), { base, edits }, SERVER_FIELDS)
}

const WAIT_LABEL = "settingsFields.server.upstream_timeout_ms.label"

test("inheritedPhrase names the value of the other field, with its unit, while the field has none", () => {
  assert.deepEqual(inherited("forwarder_timeout_ms"), {
    key: "settings.inherits",
    values: { label: WAIT_LABEL, value: 800, unit: "milliseconds" },
  })
})

test("inheritedPhrase gives the key with no unit for a field with none", () => {
  assert.deepEqual(inherited("forwarder_retries"), {
    key: "settings.inheritsBare",
    values: { label: "settingsFields.server.max_retries.label", value: 2 },
  })
})

test("inheritedPhrase gives nothing while the field has a value, read or typed", () => {
  assert.equal(inherited("forwarder_timeout_ms", {}, { ...READ, forwarder_timeout_ms: 500 }), null)
  assert.equal(inherited("forwarder_timeout_ms", { forwarder_timeout_ms: "500" }), null)
  // A value that does not parse is still a value, and its error shows.
  assert.equal(inherited("forwarder_timeout_ms", { forwarder_timeout_ms: "5x" }), null)
})

// The line shows only where the field says "Not set", so it never names
// a value that the save would not give.
test("inheritedPhrase shows the line after Use the default on a field with a value", () => {
  const base = { ...READ, forwarder_timeout_ms: 500 }
  assert.equal(inherited("forwarder_timeout_ms", { forwarder_timeout_ms: null }, base)?.key, "settings.inherits")
  assert.equal(
    inherited("forwarder_retries", { forwarder_retries: null }, { ...READ, forwarder_retries: 1 })?.values.value,
    2,
  )
})

test("inheritedPhrase gives nothing for a read value that the user empties, which is an error", () => {
  const base = { ...READ, forwarder_timeout_ms: 500 }
  for (const input of ["", "  "]) {
    assert.equal(inherited("forwarder_timeout_ms", { forwarder_timeout_ms: input }, base), null, JSON.stringify(input))
  }
  assert.equal(showsNotSet(ruled("forwarder_timeout_ms"), 500, ""), false)
})

test("inheritedPhrase shows the line for a null read with a blank input", () => {
  for (const input of ["", "  "]) {
    assert.equal(
      inherited("forwarder_timeout_ms", { forwarder_timeout_ms: input })?.key,
      "settings.inherits",
      JSON.stringify(input),
    )
  }
  // A key that the answer lacks counts as null too.
  const lacking = Object.fromEntries(Object.entries(READ).filter(([key]) => key !== "forwarder_timeout_ms"))
  assert.equal(inherited("forwarder_timeout_ms", {}, lacking)?.key, "settings.inherits")
})

test("inheritedPhrase gives nothing for a null read with a typed value, as the input shows it", () => {
  assert.equal(inherited("forwarder_retries", { forwarder_retries: "0" }), null)
  assert.equal(inherited("forwarder_retries", { forwarder_retries: "x" }), null)
})

test("inheritedPhrase follows an edit of the field that it inherits", () => {
  const edited = inherited("forwarder_timeout_ms", { upstream_timeout_ms: " 1500 " })
  assert.equal(edited?.values.value, 1500)
  // "Use the default" there shows its default, 2000.
  assert.equal(inherited("forwarder_timeout_ms", { upstream_timeout_ms: null })?.values.value, 2000)
})

test("inheritedPhrase gives nothing while the input that it inherits is empty or does not parse", () => {
  assert.equal(inherited("forwarder_timeout_ms", { upstream_timeout_ms: "" }), null)
  assert.equal(inherited("forwarder_timeout_ms", { upstream_timeout_ms: "15x" }), null)
  assert.equal(inherited("forwarder_timeout_ms", { upstream_timeout_ms: "99999999999999999" }), null)
  assert.equal(inherited("forwarder_timeout_ms", {}, { ...READ, upstream_timeout_ms: null }), null)
})

// While "UDP queries per minute" is not set, UDP takes the bar of
// "Queries per minute", 1000 by default, and 0 is a value that the line
// names too, as the bar is then off for UDP as well.
test("inheritedPhrase names the bar of all queries for the bar of UDP while it is not set", () => {
  const base = { rate_udp_queries_per_minute: null, rate_queries_per_minute: 600 }
  const udp = (edits: Record<string, Input> = {}, read: Record<string, unknown> = base) =>
    inherited("rate_udp_queries_per_minute", edits, read)
  assert.deepEqual(udp(), {
    key: "settings.inheritsBare",
    values: { label: "settingsFields.server.rate_queries_per_minute.label", value: 600 },
  })
  assert.equal(udp({ rate_queries_per_minute: null })?.values.value, 1000)
  assert.equal(udp({ rate_queries_per_minute: "0" })?.values.value, 0)
  assert.equal(
    udp({ rate_udp_queries_per_minute: null }, { ...base, rate_udp_queries_per_minute: 200 })?.values.value,
    600,
  )
  assert.equal(udp({}, { ...base, rate_udp_queries_per_minute: 200 }), null)
  assert.equal(udp({ rate_udp_queries_per_minute: "0" }), null)
})

test("inheritedPhrase gives nothing for a field with no inherits, or whose other field the form lacks", () => {
  assert.equal(inherited("max_retries", {}, { ...READ, max_retries: null }), null)
  assert.equal(inheritedPhrase(ruled("forwarder_timeout_ms"), { base: READ, edits: {} }, []), null)
})

test("a shared key goes as its name, No key as null, and a pick back to no key is no change", () => {
  const key = field("zones.notify_key")
  assert.deepEqual(valueOf(key, "notify.example.com"), { ok: true, value: "notify.example.com" })
  assert.deepEqual(valueOf(key, ""), { ok: true, value: null })
  // "No key" is the way back, so the field has no "Use the default".
  assert.equal(canReset({ ...key, ruled: true }, "notify.example.com"), false)
})
