// The rules of the panel "Zone defaults" and of its drawer: the default time to live, the lifetime of
// the NS records and the serial scheme of a primary zone.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import { keyFor } from "../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import {
  DEFAULTS_HELP,
  DEFAULTS_KEYS,
  DEFAULTS_LABELS,
  type DefaultsBody,
  defaultsBody,
  defaultsClash,
  defaultsEdited,
  defaultsErrors,
  type DefaultsInputs,
  defaultsInputs,
  defaultsKeys,
  defaultsLimits,
  type DefaultsRead,
  defaultsRebase,
  defaultsReview,
  defaultsSaveBody,
  defaultsValue,
  inForceLine,
  nsTtlStep,
  schemeMoves,
} from "../../../features/zones/ns-ttl.ts"
import { transfersPendingAfter } from "../../../features/zones/transfers/transfers.ts"
import { english, readFixture } from "../../helpers.ts"

const fixture = readFixture()

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return {
    id: "home-arpa",
    name: "home.arpa.",
    kind: "primary",
    enabled: true,
    signed: false,
    state: "static",
    ...parts,
  }
}

// A zone that sets each default, and one that inherits each. A server gives all three.
const OWN: DefaultsRead = {
  default_ttl: { set: 900, in_force: 900 },
  ns_ttl: { set: 3600, in_force: 3600 },
  serial_scheme: { set: "date", in_force: "date" },
}
const INHERITED: DefaultsRead = {
  default_ttl: { set: null, in_force: 300 },
  ns_ttl: { set: null, in_force: 86400 },
  serial_scheme: { set: null, in_force: "increment" },
}
const own = (parts: Partial<DefaultsInputs> = {}): DefaultsInputs => ({ ...defaultsInputs(OWN), ...parts })
const inherited = (parts: Partial<DefaultsInputs> = {}): DefaultsInputs => ({ ...defaultsInputs(INHERITED), ...parts })

function without(spec: OpenApiDocument, schema: string, field: string): OpenApiDocument {
  const copy = structuredClone(spec)
  const properties = copy.components?.schemas?.[schema]?.properties
  assert.ok(properties && Object.hasOwn(properties, field), `${schema}.${field}`)
  delete properties[field]
  return copy
}

function problem(status: number, type: string, more: Partial<Problem> = {}): Problem {
  return { type, title: "Refused", status, ...more }
}

const APPLIED: Applied = { revision: 45, command: "api:1", warnings: [] }

test("a primary shows each default that its read carries, and another kind of zone shows none", () => {
  assert.deepEqual(defaultsKeys(zone(OWN)), ["default_ttl", "ns_ttl", "serial"])
  assert.deepEqual(defaultsKeys(zone({ ns_ttl: { set: null, in_force: 1 } })), ["ns_ttl"])
  assert.deepEqual(defaultsKeys(zone()), [])
  for (const kind of ["secondary", "secondary_catalog", "stub", "catalog", "local_root"] as const) {
    assert.deepEqual(defaultsKeys(zone({ ...OWN, kind })), [], kind)
  }
})

test("a value is the seconds of the zone, 0 included, its scheme, or Not set", () => {
  assert.deepEqual(defaultsValue(0), { key: "zones.nsTtl.seconds", values: { count: 0 } })
  assert.deepEqual(defaultsValue("date"), { key: "zones.defaults.scheme", values: { scheme: "date" } })
  assert.deepEqual(defaultsValue(null), { key: "settings.notSet", values: {} })
})

test("the line in force says the value and whether the zone sets it or inherits it", () => {
  assert.deepEqual(
    DEFAULTS_KEYS.map((key) => inForceLine(OWN, key)),
    [
      { key: "zones.nsTtl.inForceOwn", values: { count: 900 } },
      { key: "zones.nsTtl.inForceOwn", values: { count: 3600 } },
      { key: "zones.defaults.schemeOwn", values: { scheme: "date" } },
    ],
  )
  assert.deepEqual(
    DEFAULTS_KEYS.map((key) => inForceLine(INHERITED, key)),
    [
      { key: "zones.defaults.inForceDns", values: { count: 300 } },
      { key: "zones.nsTtl.inForceInherited", values: { count: 86400 } },
      { key: "zones.defaults.schemeInherited", values: { scheme: "increment" } },
    ],
  )
})

test("each key that the rows give has a text, with a form for one where it counts", () => {
  for (const key of DEFAULTS_KEYS) {
    assert.equal(typeof english(DEFAULTS_LABELS[key]), "string", key)
    assert.equal(typeof english(DEFAULTS_HELP[key]), "string", key)
    for (const line of [inForceLine(OWN, key), inForceLine(INHERITED, key)]) {
      assert.ok(line !== null)
      assert.equal(typeof english(line.key), "string", line.key)
      if ("count" in line.values) assert.equal(typeof english(`${line.key}_one`), "string", `${line.key}_one`)
    }
  }
})

test("the inputs are the values of the zone, and empty or default where it inherits", () => {
  assert.deepEqual(defaultsInputs(OWN), { default_ttl: "900", ns_ttl: "3600", serial: "date" })
  assert.deepEqual(defaultsInputs(INHERITED), { default_ttl: "", ns_ttl: "", serial: "default" })
  assert.equal(defaultsInputs({ ns_ttl: { set: 0, in_force: 0 } }).ns_ttl, "0")
})

test("the limits are those of zones.default_ttl and zones.ns_ttl of the schema", () => {
  const range = { least: 0, most: 2147483647 }
  assert.deepEqual(defaultsLimits(fixture), { default_ttl: range, ns_ttl: range })
  assert.deepEqual(defaultsLimits(without(fixture, "ServerPatch", "zones.ns_ttl")), { default_ttl: range, ns_ttl: {} })
  assert.deepEqual(defaultsLimits(without(fixture, "ServerPatch", "zones.default_ttl")), {
    default_ttl: {},
    ns_ttl: range,
  })
})

test("a lifetime that is not a whole number, or is outside the range, is an error of its own field", () => {
  const limits = { default_ttl: { least: 0, most: 2147483647 }, ns_ttl: { least: 0, most: 2147483647 } }
  for (const text of ["", " 600 ", "0", "2147483647"]) {
    assert.deepEqual(defaultsErrors(own({ default_ttl: text, ns_ttl: text }), limits), {}, text)
  }
  const whole = { key: "settings.wholeNumber", values: {} }
  const range = { key: "zones.nsTtl.range", values: { least: 0, most: 2147483647 } }
  assert.deepEqual(defaultsErrors(own({ default_ttl: "1h", ns_ttl: "-1" }), limits), {
    default_ttl: whole,
    ns_ttl: range,
  })
  assert.deepEqual(defaultsErrors(own({ ns_ttl: "6.5" }), limits), { ns_ttl: whole })
  assert.deepEqual(defaultsErrors(own({ default_ttl: "2147483648" }), limits), { default_ttl: range })
  assert.deepEqual(defaultsErrors(own({ ns_ttl: "99999999999999999999" }), limits), {
    ns_ttl: { key: "settings.wholeTooLarge", values: {} },
  })
  // Without the limits of the schema, the server checks the range.
  assert.deepEqual(defaultsErrors(own({ ns_ttl: "2147483648" }), { default_ttl: {}, ns_ttl: {} }), {})
})

test("the body holds only what changed, and names the scheme serial, as PATCH does", () => {
  assert.deepEqual(defaultsBody(OWN, own()), {})
  assert.deepEqual(defaultsBody(INHERITED, inherited()), {})
  assert.deepEqual(defaultsBody(OWN, own({ default_ttl: "600" })), { default_ttl: 600 })
  assert.deepEqual(defaultsBody(OWN, own({ ns_ttl: "0" })), { ns_ttl: 0 })
  assert.deepEqual(defaultsBody(OWN, own({ serial: "unixtime" })), { serial: "unixtime" })
  // A scheme equal to the one in force is still a value of the zone.
  assert.deepEqual(defaultsBody(INHERITED, inherited({ serial: "increment" })), { serial: "increment" })
  // A text that does not read sends nothing.
  assert.deepEqual(defaultsBody(OWN, own({ default_ttl: "x" })), {})
})

test("the inherited value sends null for each setting, and never the value in force", () => {
  assert.deepEqual(defaultsBody(OWN, { default_ttl: "", ns_ttl: "  ", serial: "default" }), {
    default_ttl: null,
    ns_ttl: null,
    serial: null,
  })
})

test("a new value or a text that does not read is a change, and a value that the user takes back is none", () => {
  for (const text of ["3600", " 3600 ", "03600"]) assert.equal(defaultsEdited(OWN, own({ ns_ttl: text })), false, text)
  assert.equal(defaultsEdited(OWN, own({ ns_ttl: "" })), true)
  assert.equal(defaultsEdited(OWN, own({ default_ttl: "600" })), true)
  assert.equal(defaultsEdited(OWN, own({ serial: "default" })), true)
  assert.equal(defaultsEdited(INHERITED, inherited()), false)
  assert.equal(defaultsEdited(INHERITED, inherited({ default_ttl: "x" })), true)
})

test("the review gives the old value of the read and the new value of the body, one line for each change", () => {
  const seconds = (count: number) => ({ key: "zones.nsTtl.seconds", values: { count } })
  const notSet = { key: "settings.notSet", values: {} }
  assert.deepEqual(defaultsReview(OWN, { default_ttl: 600, ns_ttl: null, serial: null }), [
    { key: "default_ttl", old: seconds(900), new: seconds(600) },
    { key: "ns_ttl", old: seconds(3600), new: notSet },
    { key: "serial", old: { key: "zones.defaults.scheme", values: { scheme: "date" } }, new: notSet },
  ])
  assert.deepEqual(defaultsReview(OWN, {}), [])
  // After an unknown outcome, the body that went can hold the value of the new read. The review
  // then gives no line, and the save sends it again.
  assert.deepEqual(defaultsReview(OWN, { ns_ttl: 3600, serial: "date" }), [])
})

test("the review warns of another scheme than the one in force, and of no other change", () => {
  // OWN has date in force, and INHERITED has increment, from the DNS settings.
  assert.equal(schemeMoves(INHERITED, { serial: "date" }, "increment"), true)
  assert.equal(schemeMoves(OWN, { serial: null }, "increment"), true)
  assert.equal(schemeMoves(OWN, { serial: null }, "date"), false)
  assert.equal(schemeMoves(INHERITED, { serial: "increment" }, "increment"), false)
  assert.equal(schemeMoves(OWN, { default_ttl: 600, ns_ttl: null }, "increment"), false)
  // A scheme of the DNS settings that the console did not read can be another one.
  assert.equal(schemeMoves(OWN, { serial: null }, undefined), true)
})

test("a new read moves each field that the user did not change, and keeps the others", () => {
  const moved: DefaultsRead = {
    default_ttl: { set: 1800, in_force: 1800 },
    ns_ttl: { set: 7200, in_force: 7200 },
    serial_scheme: { set: "unixtime", in_force: "unixtime" },
  }
  assert.deepEqual(defaultsRebase(OWN, moved, own()), defaultsInputs(moved))
  assert.deepEqual(defaultsRebase(OWN, moved, own({ default_ttl: "600" })), {
    ...defaultsInputs(moved),
    default_ttl: "600",
  })
  assert.deepEqual(defaultsRebase(OWN, moved, own({ serial: "default" })), {
    ...defaultsInputs(moved),
    serial: "default",
  })
  // The value of the read in another text is no change, so it never goes back over the other change.
  assert.equal(defaultsRebase(OWN, moved, own({ ns_ttl: "03600" })).ns_ttl, "7200")
  // A text that does not read stays, so the check can name it.
  assert.equal(defaultsRebase(OWN, moved, own({ ns_ttl: "x" })).ns_ttl, "x")
})

test("after an unknown outcome the same body goes again, also to a read that holds it", () => {
  assert.deepEqual(defaultsSaveBody(OWN, own({ ns_ttl: "" }), null), { ns_ttl: null })
  const sent: DefaultsBody = { ns_ttl: null }
  assert.deepEqual(defaultsSaveBody(INHERITED, inherited(), sent), sent)
})

test("a save closes the drawer with its own toast, which links to the revision", () => {
  const phrase = { key: "zones.defaults.saved", values: { name: "home.arpa", revision: 45 } }
  assert.deepEqual(nsTtlStep({ kind: "saved", answer: APPLIED }, "home.arpa"), {
    kind: "close",
    notice: { kind: "saved", phrase, revision: 45 },
    leave: false,
  })
})

test("a refusal of a setting shows under its field, and any other refusal above the fields", () => {
  for (const setting of DEFAULTS_KEYS) {
    const refused = problem(422, "/problems/invalid-configuration", { setting })
    const form = { kind: "form", problem: refused }
    assert.deepEqual(nsTtlStep({ kind: "refused", problem: refused, replay: false }, "home.arpa"), {
      ...form,
      onField: true,
      field: setting,
    })
    // A replay holds the first refusal in its detail, so it shows above the fields.
    assert.deepEqual(nsTtlStep({ kind: "refused", problem: refused, replay: true }, "home.arpa"), {
      ...form,
      onField: false,
    })
  }
  const above = [problem(422, "/problems/invalid-configuration"), problem(422, "x", { setting: "serial_scheme" })]
  for (const bare of above) {
    assert.deepEqual(nsTtlStep({ kind: "refused", problem: bare, replay: false }, "home.arpa"), {
      kind: "form",
      problem: bare,
      onField: false,
    })
  }
  const denied = problem(403, "/problems/forbidden")
  assert.deepEqual(nsTtlStep({ kind: "failed", problem: denied }, "home.arpa"), {
    kind: "form",
    problem: denied,
    onField: false,
  })
})

test("a move, a frozen zone, a zone that is gone, an unknown outcome and an abort act as in the transfers", () => {
  const stale = problem(409, "/problems/stale-revision", { current_revision: 46 })
  assert.deepEqual(nsTtlStep({ kind: "conflict", problem: stale }, "home.arpa"), { kind: "moved", revision: 46 })
  const frozen = problem(409, "/problems/zone-frozen")
  assert.deepEqual(nsTtlStep({ kind: "failed", problem: frozen }, "home.arpa"), {
    kind: "close",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    leave: false,
  })
  const gone = problem(404, "/problems/not-found")
  const left = nsTtlStep({ kind: "failed", problem: gone }, "home.arpa")
  assert.ok(left.kind === "close" && left.leave)
  const lost = problem(0, "console/network")
  assert.deepEqual(nsTtlStep({ kind: "unknown", problem: lost }, "home.arpa"), { kind: "unknown", problem: lost })
  assert.deepEqual(nsTtlStep({ kind: "aborted" }, "home.arpa"), { kind: "aborted" })
})

test("the key of a save stays after an unknown outcome, and goes after a refusal", () => {
  const body: DefaultsBody = { ns_ttl: 600 }
  const sent = { key: keyFor(null, body), body }
  const unknown: SentOutcome<Applied> = { kind: "unknown", problem: problem(0, "console/network") }
  assert.equal(keyFor(transfersPendingAfter(unknown, sent), body), sent.key)
  const refused: SentOutcome<Applied> = { kind: "refused", problem: problem(422, "x"), replay: false }
  assert.notEqual(keyFor(transfersPendingAfter(refused, sent), body), sent.key)
})

test("a newer read clashes where it holds another value for a default that the user changed", () => {
  const read = { ...OWN, ns_ttl: { set: 7200, in_force: 7200 } }
  assert.equal(defaultsClash(OWN, read, own({ ns_ttl: "600" })), true)
  assert.equal(defaultsClash(OWN, read, own({ ns_ttl: "7200" })), false)
  assert.equal(defaultsClash(OWN, read, own({ default_ttl: "600" })), false)
  assert.equal(defaultsClash(OWN, read, own()), false)
})
