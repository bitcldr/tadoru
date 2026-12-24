// The rules of "Add a public forwarder".
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  afterUse,
  chosenTransport,
  draftInput,
  holdsEntries,
  nextList,
  offersPicker,
  outcomeOfUse,
  pickChanges,
  pickerFocus,
  pickerFooter,
  pickerView,
  profileFacts,
  resolutionInput,
  safeLink,
  setsForward,
  shownProfiles,
  transportsOf,
} from "../../../features/settings/catalog.ts"
import type { ForwarderProfile } from "../../../lib/api/forwarders.ts"
import { type Field, FIELDS } from "../../../lib/drafts/fields.ts"
import { english, readFixture } from "../../helpers.ts"

const QUAD9: ForwarderProfile = {
  id: "quad9-secure",
  operator: "Quad9",
  service: "Quad9 Secure",
  filters: ["malware"],
  dnssec: "yes",
  ecs: "no",
  entries: [
    { transport: "udp", entries: ["9.9.9.9:53", "149.112.112.112:53", "[2620:fe::fe]:53"] },
    { transport: "https", entries: ["https://dns.quad9.net/dns-query (9.9.9.9, 149.112.112.112)"] },
    { transport: "tls", entries: ["tls://dns.quad9.net (9.9.9.9, 149.112.112.112)"] },
  ],
  privacy: "https://quad9.net/privacy/policy/",
  homepage: "https://quad9.net/",
  as_of: "2026-11-01",
  in_use: ["tls"],
  usable: ["udp", "https", "tls"],
}
const FAMILY: ForwarderProfile = {
  ...QUAD9,
  id: "example-family",
  operator: "Exämple Inc.",
  service: "Example DNS Family",
  filters: ["malware", "adult"],
  entries: [{ transport: "tls", entries: ["tls://family.dns.example (192.0.2.1, 192.0.2.2)"] }],
  in_use: [],
}
const PLAIN: ForwarderProfile = {
  ...QUAD9,
  id: "another",
  operator: "Another Ltd.",
  service: "1.1.1.1",
  filters: [],
  entries: [{ transport: "udp", entries: ["1.1.1.1:53", "1.0.0.1:53"] }],
  in_use: [],
}
const CATALOG = [QUAD9, FAMILY, PLAIN]

function field(key: string): Field {
  const found = FIELDS.find((entry) => entry.file === "server" && entry.key === key)
  assert.ok(found, key)
  return found
}
const FORWARDERS = field("forwarders")
const RESOLUTION = field("resolution")

// A profile of a newer server, with words that the generated types do not know yet.
function newer(profile: ForwarderProfile, change: Record<string, unknown>): ForwarderProfile {
  return { ...profile, ...change } as ForwarderProfile
}

// offersPicker

test("a writer gets the button on Forwarders and on Servers of a forward", () => {
  assert.equal(offersPicker("forwarders", FORWARDERS, true), true)
  assert.equal(offersPicker("forward", { table: "forward", key: "to" }, true), true)
})

test("a viewer, a read-only field and another field get no button", () => {
  assert.equal(offersPicker("forwarders", FORWARDERS, false), false)
  assert.equal(offersPicker("forward", { table: "forward", key: "to" }, false), false)
  assert.equal(offersPicker("forwarders", { ...FORWARDERS, readOnly: true }, true), false)
  assert.equal(offersPicker("forwarders", field("ecs_network"), true), false)
  assert.equal(offersPicker("forwarders", { ...FORWARDERS, file: "node" }, true), false)
  assert.equal(offersPicker("forward", { table: "forward", key: "suffix" }, true), false)
  assert.equal(offersPicker("forward", { table: "zones.transfer.allow", key: "to" }, true), false)
  // The target and the place must agree.
  assert.equal(offersPicker("forward", FORWARDERS, true), false)
  assert.equal(offersPicker("forwarders", { table: "forward", key: "to" }, true), false)
})

// shownProfiles

test("an empty search shows every service in the order of the server", () => {
  assert.deepEqual(shownProfiles(CATALOG, "", null), { profiles: CATALOG, picked: null })
  assert.deepEqual(shownProfiles(CATALOG, "   ", "another"), { profiles: CATALOG, picked: "another" })
})

test("the search finds the service and the operator, with no case and no accent", () => {
  assert.deepEqual(shownProfiles(CATALOG, "family", null).profiles, [FAMILY])
  assert.deepEqual(shownProfiles(CATALOG, "another ltd", null).profiles, [PLAIN])
  assert.deepEqual(shownProfiles(CATALOG, "QUAD9", null).profiles, [QUAD9])
  assert.deepEqual(shownProfiles(CATALOG, "example", null).profiles, [FAMILY])
  assert.deepEqual(shownProfiles(CATALOG, "Exämple", null).profiles, [FAMILY])
  assert.deepEqual(shownProfiles(CATALOG, "exa inc", null).profiles, [FAMILY])
  // The accent is on the side of the service, or of the search, or of both.
  const cafe = { ...PLAIN, id: "cafe", service: "Café DNS", operator: "Bistro" }
  assert.deepEqual(shownProfiles([cafe], "cafe", null).profiles, [cafe])
  assert.deepEqual(shownProfiles([cafe], "CAFÉ", null).profiles, [cafe])
  assert.deepEqual(shownProfiles([cafe], "biströ", null).profiles, [cafe])
  // A dot is part of the word, so 1.1.1.1 finds the service of that name alone.
  assert.deepEqual(shownProfiles(CATALOG, "1.1.1.1", null).profiles, [PLAIN])
  assert.deepEqual(shownProfiles(CATALOG, "9.9", null).profiles, [])
})

test("a search with no match shows no service and clears the pick", () => {
  assert.deepEqual(shownProfiles(CATALOG, "nothing here", "quad9-secure"), { profiles: [], picked: null })
})

test("a search that hides the picked service clears the pick, and one that keeps it keeps the pick", () => {
  assert.equal(shownProfiles(CATALOG, "family", "quad9-secure").picked, null)
  assert.equal(shownProfiles(CATALOG, "quad", "quad9-secure").picked, "quad9-secure")
  assert.equal(shownProfiles(CATALOG, "", "gone").picked, null)
})

// transportsOf

test("the transports come in the order of the console, each with its words and its mark of use", () => {
  assert.deepEqual(transportsOf(QUAD9), [
    {
      transport: "tls",
      label: { key: "settings.catalog.transports.tls.label", values: {} },
      about: { key: "settings.catalog.transports.tls.about", values: {} },
      entries: ["tls://dns.quad9.net (9.9.9.9, 149.112.112.112)"],
      inUse: true,
      refused: null,
    },
    {
      transport: "https",
      label: { key: "settings.catalog.transports.https.label", values: {} },
      about: { key: "settings.catalog.transports.https.about", values: {} },
      entries: ["https://dns.quad9.net/dns-query (9.9.9.9, 149.112.112.112)"],
      inUse: false,
      refused: null,
    },
    {
      transport: "udp",
      label: { key: "settings.catalog.transports.udp.label", values: {} },
      about: { key: "settings.catalog.transports.udp.about", values: {} },
      entries: ["9.9.9.9:53", "149.112.112.112:53", "[2620:fe::fe]:53"],
      inUse: false,
      refused: null,
    },
  ])
})

test("the order is tls, https, quic, h3, tcp, udp, and a service with one transport gives it alone", () => {
  const all = newer(QUAD9, {
    entries: ["udp", "tcp", "h3", "quic", "https", "tls"].map((transport) => ({ transport, entries: [transport] })),
    in_use: [],
  })
  assert.deepEqual(
    transportsOf(all).map((choice) => choice.transport),
    ["tls", "https", "quic", "h3", "tcp", "udp"],
  )
  assert.deepEqual(
    transportsOf(FAMILY).map((choice) => choice.transport),
    ["tls"],
  )
})

test("a transport that the console does not know comes last, as the server writes it", () => {
  const odd = newer(QUAD9, {
    entries: [
      { transport: "socks", entries: ["socks://a"] },
      { transport: "udp", entries: ["9.9.9.9:53"] },
      { transport: "doh3", entries: ["doh3://b"] },
    ],
    in_use: ["socks"],
    usable: ["socks"],
  })
  const choices = transportsOf(odd)
  assert.deepEqual(
    choices.map((choice) => choice.transport),
    ["udp", "socks", "doh3"],
  )
  assert.deepEqual(choices[1], {
    transport: "socks",
    label: "socks",
    about: { key: "settings.catalog.transports.other", values: {} },
    entries: ["socks://a"],
    inUse: true,
    refused: null,
  })
  assert.equal(english("settings.catalog.transports.other"), "A transport that this console does not know.")
})

// The server says which transports it takes. The reason names QUIC where that is why, and the text of
// any other transport stays general, because only the server knows its rule.
test("a transport that the server does not take gives its reason, and the others give none", () => {
  const behindProxy = newer(QUAD9, {
    entries: ["udp", "h3", "quic", "tls", "doh3"].map((transport) => ({ transport, entries: [transport] })),
    usable: ["tls"],
  })
  assert.deepEqual(
    transportsOf(behindProxy).map((choice) => [choice.transport, choice.refused?.key ?? null]),
    [
      ["tls", null],
      ["quic", "settings.catalog.refused.quic"],
      ["h3", "settings.catalog.refused.quic"],
      ["udp", "settings.catalog.refused.other"],
      ["doh3", "settings.catalog.refused.other"],
    ],
  )
})

test("a profile with no usable refuses no transport, and an empty list refuses each one", () => {
  const refusals = (profile: ForwarderProfile) => transportsOf(profile).map((choice) => choice.refused !== null)
  const silent: Partial<ForwarderProfile> = { ...QUAD9 }
  delete silent.usable
  assert.deepEqual(refusals(silent as ForwarderProfile), [false, false, false])
  assert.deepEqual(refusals(newer(QUAD9, { usable: [] })), [true, true, true])
})

test("each transport of the schema has a place in the order of the console and its words", () => {
  const schema = readFixture().components?.schemas?.ForwarderTransport as { enum?: string[] } | undefined
  assert.ok(schema?.enum && schema.enum.length >= 5, "the fixture has no ForwarderTransport")
  const all = newer(QUAD9, { entries: schema.enum.map((transport) => ({ transport, entries: [] })), in_use: [] })
  for (const choice of transportsOf(all)) {
    assert.notEqual(typeof choice.label, "string", choice.transport)
    if (typeof choice.label === "string") continue
    assert.equal(typeof english(choice.label.key), "string", choice.label.key)
    assert.equal(typeof english(choice.about.key), "string", choice.about.key)
  }
})

// profileFacts

test("the facts of a service give a phrase for each value, and the two links", () => {
  assert.deepEqual(profileFacts(FAMILY), {
    filters: [
      { key: "settings.catalog.filter.malware", values: {} },
      { key: "settings.catalog.filter.adult", values: {} },
    ],
    dnssec: { key: "settings.catalog.dnssecValue.yes", values: {} },
    ecs: { key: "settings.catalog.ecsValue.no", values: {} },
    asOf: { key: "settings.catalog.asOf", values: { date: "2026-11-01" } },
    privacy: "https://quad9.net/privacy/policy/",
    homepage: "https://quad9.net/",
  })
})

test("each word of filters has its words, an empty set says none, and an unknown word stays as written", () => {
  const all = newer(QUAD9, { filters: ["malware", "adult", "ads", "gambling"] })
  assert.deepEqual(profileFacts(all).filters, [
    { key: "settings.catalog.filter.malware", values: {} },
    { key: "settings.catalog.filter.adult", values: {} },
    { key: "settings.catalog.filter.ads", values: {} },
    "gambling",
  ])
  assert.deepEqual(profileFacts(PLAIN).filters, [{ key: "settings.catalog.filter.none", values: {} }])
  const schema = readFixture().components?.schemas?.ForwarderFilter as { enum?: string[] } | undefined
  assert.ok(schema?.enum, "the fixture has no ForwarderFilter")
  for (const word of schema.enum) {
    const [phrase] = profileFacts(newer(QUAD9, { filters: [word] })).filters
    assert.equal(typeof phrase, "object", word)
    if (typeof phrase === "object") assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

test("yes, no and unknown of dnssec and ecs have their sentences, and a new value gives other", () => {
  for (const value of ["yes", "no", "unknown"]) {
    const facts = profileFacts(newer(QUAD9, { dnssec: value, ecs: value }))
    assert.deepEqual(facts.dnssec, { key: `settings.catalog.dnssecValue.${value}`, values: {} })
    assert.deepEqual(facts.ecs, { key: `settings.catalog.ecsValue.${value}`, values: {} })
    assert.equal(typeof english(facts.dnssec.key), "string")
    assert.equal(typeof english(facts.ecs.key), "string")
  }
  const facts = profileFacts(newer(QUAD9, { dnssec: "partial", ecs: "sometimes" }))
  assert.deepEqual(facts.dnssec, { key: "settings.catalog.dnssecValue.other", values: { value: "partial" } })
  assert.deepEqual(facts.ecs, { key: "settings.catalog.ecsValue.other", values: { value: "sometimes" } })
  const schema = readFixture().components?.schemas?.ForwarderStated as { enum?: string[] } | undefined
  assert.deepEqual(schema?.enum, ["yes", "no", "unknown"])
})

test("a link that is not https does not show", () => {
  const facts = profileFacts(newer(QUAD9, { privacy: "http://quad9.net/privacy", homepage: "javascript:alert(1)" }))
  assert.equal(facts.privacy, null)
  assert.equal(facts.homepage, null)
})

// safeLink

test("safeLink keeps an https page alone", () => {
  assert.equal(safeLink("https://quad9.net/privacy/policy/"), "https://quad9.net/privacy/policy/")
  assert.equal(safeLink("HTTPS://Quad9.net"), "https://quad9.net/")
  assert.equal(safeLink("http://quad9.net/"), null)
  assert.equal(safeLink("javascript:alert(1)"), null)
  assert.equal(safeLink("quad9.net/privacy"), null)
  assert.equal(safeLink(""), null)
})

// nextList and holdsEntries

test("a replace gives the entries of the transport, one on each line, whatever the input holds", () => {
  const entries = ["9.9.9.9:53", "149.112.112.112:53"]
  assert.equal(nextList("replace", "", entries), "9.9.9.9:53\n149.112.112.112:53")
  assert.equal(nextList("replace", "1.1.1.1:53\n1.0.0.1:53", entries), "9.9.9.9:53\n149.112.112.112:53")
})

test("an add keeps the old lines, and adds only the entries that the input does not hold", () => {
  const entries = ["9.9.9.9:53", "149.112.112.112:53"]
  assert.equal(nextList("add", "1.1.1.1:53", entries), "1.1.1.1:53\n9.9.9.9:53\n149.112.112.112:53")
  assert.equal(nextList("add", "9.9.9.9:53\n1.1.1.1:53", entries), "9.9.9.9:53\n1.1.1.1:53\n149.112.112.112:53")
  assert.equal(nextList("add", "", ["9.9.9.9:53"]), "9.9.9.9:53")
})

// The catalog writes each plain entry as the field shows a saved one, with its port, such as
// 9.9.9.9:53 and [2620:fe::fe]:53. So an add of a service that the list holds already adds
// nothing, and an add of a service that the list holds in part adds the rest.
test("an add of a service already in the list, written as the server shows it, adds nothing", () => {
  const shown = "9.9.9.9:53\n149.112.112.112:53\n[2620:fe::fe]:53"
  assert.deepEqual(outcomeOfUse("forwarders", { list: shown }, QUAD9, "udp", "add"), {
    kind: "use",
    changes: [{ key: "forwarders", input: shown }],
  })
  assert.deepEqual(outcomeOfUse("forward", { list: "1.1.1.1:53\n1.0.0.1:53" }, PLAIN, "udp", "add"), {
    kind: "use",
    changes: [{ key: "to", input: "1.1.1.1:53\n1.0.0.1:53" }],
  })
  assert.equal(
    nextList("add", "[2620:fe::fe]:53\n1.1.1.1:53", QUAD9.entries[0]?.entries ?? []),
    "[2620:fe::fe]:53\n1.1.1.1:53\n9.9.9.9:53\n149.112.112.112:53",
  )
})

// The add compares the text of each line, and does not read the forms of an entry (the server
// owns them). So two texts for one server are two entries: a bare line that the user typed, and
// an encrypted entry with its addresses in another order, which the server can mark "In use".
test("an add keeps a second line for one server written as another text", () => {
  assert.equal(nextList("add", "9.9.9.9", ["9.9.9.9:53"]), "9.9.9.9\n9.9.9.9:53")
  const held = "tls://one.one.one.one (1.0.0.1, 1.1.1.1)"
  const listed = "tls://one.one.one.one (1.1.1.1, 1.0.0.1)"
  assert.equal(nextList("add", held, [listed]), `${held}\n${listed}`)
})

// The example of the route in the document holds the console to the form of the server: each
// plain entry has its port, and an IPv6 address has its brackets.
test("each plain entry of the example of the catalog route has its port, as the server shows it", () => {
  type Operation = { responses?: Record<string, { content?: Record<string, { example?: unknown }> }> }
  const read = readFixture().paths?.["/api/forwarders/catalog"]?.get as Operation | undefined
  const example = read?.responses?.["200"]?.content?.["application/json"]?.example as ForwarderProfile[] | undefined
  const plain = (example ?? []).flatMap((profile) =>
    profile.entries.filter((list) => list.transport === "udp").flatMap((list) => list.entries),
  )
  assert.ok(plain.length > 0, "the example has no plain entry")
  for (const entry of plain) assert.match(entry, /^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:]+\]):\d+$/, entry)
})

test("an add drops the blank lines of the input, and a line with spaces at its ends is the same entry", () => {
  assert.equal(nextList("add", "\n  1.1.1.1:53  \n\n   \n", ["1.1.1.1:53", "9.9.9.9:53"]), "1.1.1.1:53\n9.9.9.9:53")
})

test("the field holds entries where a line of its shown input is not blank", () => {
  assert.equal(holdsEntries(""), false)
  assert.equal(holdsEntries(" \n\t\n"), false)
  assert.equal(holdsEntries("\n9.9.9.9\n"), true)
})

// After "Use the default", the input is null, and the field shows its default.
test("after Use the default, the add starts from the default, and holds entries follows it", () => {
  const draft = { base: { forwarders: ["1.1.1.1"] }, edits: { forwarders: null } }
  const withDefault = { ...FORWARDERS, initial: ["192.0.2.53"] }
  assert.equal(draftInput(withDefault, draft), "192.0.2.53")
  assert.equal(holdsEntries(draftInput(withDefault, draft)), true)
  assert.equal(nextList("add", draftInput(withDefault, draft), ["9.9.9.9:53"]), "192.0.2.53\n9.9.9.9:53")
  const emptyDefault = { ...FORWARDERS, initial: [] }
  assert.equal(draftInput(emptyDefault, draft), "")
  assert.equal(holdsEntries(draftInput(emptyDefault, draft)), false)
  assert.equal(nextList("add", draftInput(emptyDefault, draft), ["9.9.9.9:53"]), "9.9.9.9:53")
})

test("draftInput gives the edit of the draft, or the input of the value that the form read", () => {
  assert.equal(draftInput(FORWARDERS, { base: { forwarders: ["1.1.1.1", "1.0.0.1"] }, edits: {} }), "1.1.1.1\n1.0.0.1")
  assert.equal(
    draftInput(FORWARDERS, { base: { forwarders: ["1.1.1.1"] }, edits: { forwarders: "8.8.8.8" } }),
    "8.8.8.8",
  )
  assert.equal(draftInput(RESOLUTION, { base: { resolution: "recurse" }, edits: {} }), "recurse")
  assert.equal(draftInput(FORWARDERS, { base: {}, edits: {} }), "")
})

// pickChanges and setsForward

const PICK = { entries: ["tls://dns.quad9.net (9.9.9.9)"], mode: "replace" as const }

test("a pick on Forwarders with Resolution mode at forward changes Forwarders alone", () => {
  assert.equal(setsForward("forwarders", "forward"), false)
  assert.deepEqual(pickChanges("forwarders", { list: "1.1.1.1", resolution: "forward" }, PICK), [
    { key: "forwarders", input: "tls://dns.quad9.net (9.9.9.9)" },
  ])
  assert.deepEqual(pickChanges("forwarders", { list: "1.1.1.1", resolution: "forward" }, { ...PICK, mode: "add" }), [
    { key: "forwarders", input: "1.1.1.1\ntls://dns.quad9.net (9.9.9.9)" },
  ])
})

test("a pick on Forwarders with Resolution mode at recurse also sets it to forward", () => {
  assert.equal(setsForward("forwarders", "recurse"), true)
  assert.deepEqual(pickChanges("forwarders", { list: "", resolution: "recurse" }, PICK), [
    { key: "forwarders", input: "tls://dns.quad9.net (9.9.9.9)" },
    { key: "resolution", input: "forward" },
  ])
})

test("Resolution mode changed in the draft but not saved is what the pick reads", () => {
  const toRecurse = { base: { resolution: "forward" }, edits: { resolution: "recurse" } }
  const resolution = draftInput(RESOLUTION, toRecurse)
  assert.deepEqual(pickChanges("forwarders", { list: "", resolution }, PICK), [
    { key: "forwarders", input: "tls://dns.quad9.net (9.9.9.9)" },
    { key: "resolution", input: "forward" },
  ])
  const toForward = { base: { resolution: "recurse" }, edits: { resolution: "forward" } }
  assert.deepEqual(pickChanges("forwarders", { list: "", resolution: draftInput(RESOLUTION, toForward) }, PICK), [
    { key: "forwarders", input: "tls://dns.quad9.net (9.9.9.9)" },
  ])
  // "Use the default" on Resolution mode gives the default of the server.
  const reset = { base: { resolution: "forward" }, edits: { resolution: null } }
  const withDefault = { ...RESOLUTION, initial: "recurse" }
  assert.equal(setsForward("forwarders", draftInput(withDefault, reset)), true)
})

test("resolutionInput gives Resolution mode as the draft shows it, and the form without it gives none", () => {
  const fields = [FORWARDERS, { ...RESOLUTION, initial: "forward" }]
  assert.equal(resolutionInput(fields, { base: { resolution: "forward" }, edits: {} }), "forward")
  assert.equal(
    resolutionInput(fields, { base: { resolution: "forward" }, edits: { resolution: "recurse" } }),
    "recurse",
  )
  // "Use the default" on Resolution mode gives the default of the field with its rules.
  assert.equal(resolutionInput(fields, { base: { resolution: "recurse" }, edits: { resolution: null } }), "forward")
  assert.equal(resolutionInput([FORWARDERS], { base: { resolution: "recurse" }, edits: {} }), undefined)
  assert.equal(
    resolutionInput([{ ...RESOLUTION, file: "node" }], { base: { resolution: "recurse" }, edits: {} }),
    undefined,
  )
  // The pick of a draft at recurse sets the mode to forward.
  const resolution = resolutionInput(fields, { base: { resolution: "recurse" }, edits: {} })
  assert.deepEqual(pickChanges("forwarders", { list: "9.9.9.9:53", resolution }, { ...PICK, mode: "add" }), [
    { key: "forwarders", input: "9.9.9.9:53\ntls://dns.quad9.net (9.9.9.9)" },
    { key: "resolution", input: "forward" },
  ])
})

test("Use this forwarder with Add keeps the lines, and at recurse it sets the mode too", () => {
  assert.deepEqual(outcomeOfUse("forwarders", { list: "1.1.1.1:53", resolution: "recurse" }, QUAD9, "udp", "add"), {
    kind: "use",
    changes: [
      { key: "forwarders", input: "1.1.1.1:53\n9.9.9.9:53\n149.112.112.112:53\n[2620:fe::fe]:53" },
      { key: "resolution", input: "forward" },
    ],
  })
})

test("the picker of a forward changes Servers alone, and never sets Resolution mode", () => {
  assert.equal(setsForward("forward", "recurse"), false)
  assert.deepEqual(pickChanges("forward", { list: "192.0.2.1", resolution: "recurse" }, { ...PICK, mode: "add" }), [
    { key: "to", input: "192.0.2.1\ntls://dns.quad9.net (9.9.9.9)" },
  ])
  assert.deepEqual(pickChanges("forward", { list: "192.0.2.1" }, PICK), [
    { key: "to", input: "tls://dns.quad9.net (9.9.9.9)" },
  ])
})

// pickerView

test("the view of the entry form of a forward follows pick, back, use and close", () => {
  assert.equal(pickerView("form", "pick"), "picker")
  assert.equal(pickerView("picker", "back"), "form")
  assert.equal(pickerView("picker", "use"), "form")
  assert.equal(pickerView("picker", "close"), "form")
  assert.equal(pickerView("form", "close"), "drawer")
  assert.equal(pickerView("picker", "pick"), "picker")
  assert.equal(pickerView("form", "back"), "form")
})

// pickerFocus, pickerFooter and afterUse: the picker as the second view of the entry form.

test("the picker takes the focus as it shows only as a second view: the search, or the drawer", () => {
  // The first view gets its focus from the open of the drawer.
  assert.equal(pickerFocus(false, false, true), null)
  assert.equal(pickerFocus(false, true, true), null)
  assert.equal(pickerFocus(true, false, true), "search")
  // On a phone the drawer takes it, so the keyboard does not cover the list.
  assert.equal(pickerFocus(true, true, true), "drawer")
  // A failed read and an empty catalog show no search.
  assert.equal(pickerFocus(true, false, false), "drawer")
})

test("the footer of the picker says Cancel as a first view, and Back with the edit of the form as a second", () => {
  assert.deepEqual(pickerFooter(undefined), { word: "cancel", edited: false, onBack: undefined })
  const onBack = () => undefined
  assert.deepEqual(pickerFooter({ onBack, edited: true }), { word: "back", edited: true, onBack })
  assert.deepEqual(pickerFooter({ onBack, edited: false }), { word: "back", edited: false, onBack })
})

test("Use this forwarder sets each input that the pick changes, and keeps the others", () => {
  const inputs = { suffix: "house.lan.", to: "192.168.1.1:53", dnssec: "validate", rebind_protection: true }
  assert.deepEqual(afterUse(inputs, [{ key: "to", input: "tls://dns.quad9.net (9.9.9.9)" }]), {
    ...inputs,
    to: "tls://dns.quad9.net (9.9.9.9)",
  })
  assert.deepEqual(afterUse(inputs, []), inputs)
  // The inputs of the form stay as they were: the form keeps them for Cancel.
  assert.equal(inputs.to, "192.168.1.1:53")
})

// chosenTransport and outcomeOfUse: the click on "Use this forwarder".

test("the transport shown picked is the pick of the user where the service offers it, else the first", () => {
  const choices = transportsOf(QUAD9)
  assert.equal(chosenTransport(choices, null)?.transport, "tls")
  assert.equal(chosenTransport(choices, "udp")?.transport, "udp")
  assert.equal(chosenTransport(choices, "https")?.transport, "https")
  // A transport of the service picked before: the next service starts at its own first.
  assert.equal(chosenTransport(transportsOf(PLAIN), "tls")?.transport, "udp")
  assert.equal(chosenTransport([], null), undefined)
})

test("a transport that the server does not take is never picked, and with none left there is no pick", () => {
  const plainAlone = newer(QUAD9, { usable: ["udp"] })
  assert.equal(chosenTransport(transportsOf(plainAlone), null)?.transport, "udp")
  assert.equal(chosenTransport(transportsOf(plainAlone), "tls")?.transport, "udp")
  assert.deepEqual(outcomeOfUse("forwarders", { list: "" }, plainAlone, "tls", "replace"), {
    kind: "use",
    changes: [{ key: "forwarders", input: "9.9.9.9:53\n149.112.112.112:53\n[2620:fe::fe]:53" }],
  })
  const none = newer(QUAD9, { usable: [] })
  assert.equal(chosenTransport(transportsOf(none), "tls"), undefined)
  assert.deepEqual(outcomeOfUse("forwarders", { list: "" }, none, "tls", "replace"), { kind: "missing" })
})

test("Use this forwarder puts in the entries of the picked transport, not of the first", () => {
  assert.deepEqual(outcomeOfUse("forwarders", { list: "1.1.1.1" }, QUAD9, "udp", "replace"), {
    kind: "use",
    changes: [{ key: "forwarders", input: "9.9.9.9:53\n149.112.112.112:53\n[2620:fe::fe]:53" }],
  })
  assert.deepEqual(outcomeOfUse("forwarders", { list: "1.1.1.1" }, QUAD9, "https", "replace"), {
    kind: "use",
    changes: [{ key: "forwarders", input: "https://dns.quad9.net/dns-query (9.9.9.9, 149.112.112.112)" }],
  })
  assert.deepEqual(outcomeOfUse("forwarders", { list: "" }, QUAD9, null, "replace"), {
    kind: "use",
    changes: [{ key: "forwarders", input: "tls://dns.quad9.net (9.9.9.9, 149.112.112.112)" }],
  })
  assert.deepEqual(outcomeOfUse("forward", { list: "192.0.2.1" }, FAMILY, null, "replace"), {
    kind: "use",
    changes: [{ key: "to", input: "tls://family.dns.example (192.0.2.1, 192.0.2.2)" }],
  })
})

test("Use this forwarder with no service, or a service with no transport, says Pick a service", () => {
  assert.deepEqual(outcomeOfUse("forwarders", { list: "1.1.1.1" }, undefined, "udp", "replace"), { kind: "missing" })
  const bare = newer(QUAD9, { entries: [] })
  assert.deepEqual(outcomeOfUse("forwarders", { list: "1.1.1.1" }, bare, null, "replace"), { kind: "missing" })
  assert.equal(english("settings.catalog.pickService"), "Pick a service.")
})
