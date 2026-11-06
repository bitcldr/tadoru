import assert from "node:assert/strict"
import { test } from "node:test"

import type { OpenApiDocument } from "../../../lib/api/openapi.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { NsTtlRow, ZoneRow } from "../../../lib/api/zones.ts"
import { keyFor } from "../../../lib/drafts/key.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import {
  inForceLine,
  type NsTtlBody,
  nsTtlBody,
  nsTtlEdited,
  nsTtlError,
  nsTtlInput,
  nsTtlLimits,
  nsTtlRebase,
  nsTtlReview,
  nsTtlRow,
  nsTtlSaveBody,
  nsTtlStep,
  nsTtlValue,
} from "../../../features/zones/ns-ttl.ts"
import { transfersPendingAfter } from "../../../features/zones/transfers.ts"
import { english, readFixture } from "../../helpers.ts"

const fixture = readFixture()

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "home-arpa", name: "home.arpa.", kind: "primary", enabled: true, state: "static", ...parts }
}

const OWN: NsTtlRow = { set: 3600, in_force: 3600 }
const INHERITED: NsTtlRow = { set: null, in_force: 86400 }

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

const APPLIED: Applied = { revision: 45, command: "api:1" }

test("nsTtlRow gives the row of a read that carries ns_ttl, with its value set or null", () => {
  assert.deepEqual(nsTtlRow(fixture, zone({ ns_ttl: OWN })), OWN)
  assert.deepEqual(nsTtlRow(fixture, zone({ ns_ttl: INHERITED })), INHERITED)
})

test("nsTtlRow gives no row for a stub, whose read has no ns_ttl, and none for a server whose schema lacks it", () => {
  assert.equal(nsTtlRow(fixture, zone({ kind: "stub" })), null)
  assert.equal(nsTtlRow(without(fixture, "ZoneRow", "ns_ttl"), zone({ ns_ttl: OWN })), null)
})

test("nsTtlValue gives the seconds of the zone, 0 included, or Not set", () => {
  assert.deepEqual(nsTtlValue(3600), { key: "zones.nsTtl.seconds", values: { count: 3600 } })
  assert.deepEqual(nsTtlValue(0), { key: "zones.nsTtl.seconds", values: { count: 0 } })
  assert.deepEqual(nsTtlValue(null), { key: "settings.notSet", values: {} })
})

test("inForceLine says the value in force, and whether the zone sets it or inherits it", () => {
  assert.deepEqual(inForceLine(OWN), { key: "zones.nsTtl.inForceOwn", values: { count: 3600 } })
  assert.deepEqual(inForceLine(INHERITED), { key: "zones.nsTtl.inForceInherited", values: { count: 86400 } })
})

test("each key that the row and the steps give has a text, with a form for one", () => {
  const keys = [nsTtlValue(1).key, inForceLine(OWN).key, inForceLine(INHERITED).key]
  for (const key of keys) {
    assert.equal(typeof english(key), "string", key)
    assert.equal(typeof english(`${key}_one`), "string", `${key}_one`)
  }
  const saved = nsTtlStep({ kind: "saved", answer: APPLIED }, "home.arpa")
  assert.ok(saved.kind === "close")
  assert.equal(typeof english(saved.notice.kind === "saved" ? saved.notice.phrase.key : ""), "string")
  assert.equal(typeof english("settings.notSet"), "string")
})

test("nsTtlInput gives the seconds as text, and an empty text where the zone inherits", () => {
  assert.equal(nsTtlInput(3600), "3600")
  assert.equal(nsTtlInput(0), "0")
  assert.equal(nsTtlInput(null), "")
})

test("nsTtlLimits reads the range of zones.ns_ttl of the schema", () => {
  assert.deepEqual(nsTtlLimits(fixture), { least: 0, most: 2147483647 })
  assert.deepEqual(nsTtlLimits(without(fixture, "ServerPatch", "zones.ns_ttl")), {})
})

test("nsTtlError refuses a text that is not a whole number, and a number outside the range", () => {
  const limits = { least: 0, most: 2147483647 }
  assert.equal(nsTtlError("", limits), null)
  assert.equal(nsTtlError(" 600 ", limits), null)
  assert.equal(nsTtlError("0", limits), null)
  assert.equal(nsTtlError("2147483647", limits), null)
  assert.deepEqual(nsTtlError("1h", limits), { key: "settings.wholeNumber", values: {} })
  assert.deepEqual(nsTtlError("6.5", limits), { key: "settings.wholeNumber", values: {} })
  assert.deepEqual(nsTtlError("99999999999999999999", limits), { key: "settings.wholeTooLarge", values: {} })
  const range = { key: "zones.nsTtl.range", values: { least: 0, most: 2147483647 } }
  assert.deepEqual(nsTtlError("-1", limits), range)
  assert.deepEqual(nsTtlError("2147483648", limits), range)
  // Without the limits of the schema, the server checks the range.
  assert.equal(nsTtlError("2147483648", {}), null)
  for (const key of ["settings.wholeNumber", "settings.wholeTooLarge", "zones.nsTtl.range"]) {
    assert.equal(typeof english(key), "string", key)
  }
})

test("nsTtlBody sends a new value, null to clear the value of the zone, and nothing where the value stays", () => {
  assert.deepEqual(nsTtlBody(INHERITED, "600"), { ns_ttl: 600 })
  assert.deepEqual(nsTtlBody(OWN, "600"), { ns_ttl: 600 })
  assert.deepEqual(nsTtlBody(OWN, "0"), { ns_ttl: 0 })
  // "Use the inherited value" empties the field, and the save sends null.
  assert.deepEqual(nsTtlBody(OWN, ""), { ns_ttl: null })
  assert.deepEqual(nsTtlBody(OWN, "  "), { ns_ttl: null })
  assert.deepEqual(nsTtlBody(INHERITED, ""), {})
  assert.deepEqual(nsTtlBody(OWN, "3600"), {})
  assert.deepEqual(nsTtlBody(OWN, "03600"), {})
  assert.deepEqual(nsTtlBody(OWN, "x"), {})
})

test("nsTtlEdited: a new value is a change, and a value that the user takes back is none (ZN-A-001)", () => {
  assert.equal(nsTtlEdited(OWN, "3600"), false)
  assert.equal(nsTtlEdited(OWN, " 3600 "), false)
  // The same value in another text is no change, so Review stays off.
  assert.equal(nsTtlEdited(OWN, "03600"), false)
  assert.equal(nsTtlEdited(OWN, "600"), true)
  assert.equal(nsTtlEdited(OWN, ""), true)
  assert.equal(nsTtlEdited(INHERITED, ""), false)
  assert.equal(nsTtlEdited(INHERITED, "x"), true)
})

test("nsTtlReview gives the old value of the read and the new value of the body", () => {
  assert.deepEqual(nsTtlReview(OWN, { ns_ttl: null }), { old: 3600, new: null })
  assert.deepEqual(nsTtlReview(INHERITED, { ns_ttl: 600 }), { old: null, new: 600 })
  assert.equal(nsTtlReview(OWN, {}), null)
  // After an unknown outcome, the body that went can hold the value of the
  // new read. The review then gives no line, and the save sends it again
  // (ZN-A-004).
  assert.equal(nsTtlReview(OWN, { ns_ttl: 3600 }), null)
  assert.equal(nsTtlReview(INHERITED, { ns_ttl: null }), null)
})

test("nsTtlRebase: a field that the user did not change takes the new read, and a changed field keeps its text", () => {
  const moved: NsTtlRow = { set: 7200, in_force: 7200 }
  assert.equal(nsTtlRebase(OWN, moved, "3600"), "7200")
  assert.equal(nsTtlRebase(OWN, { set: null, in_force: 86400 }, "3600"), "")
  assert.equal(nsTtlRebase(OWN, moved, "600"), "600")
  assert.equal(nsTtlRebase(OWN, moved, ""), "")
  // The value of the read in another text is no change, so it takes the new
  // read and never sends 3600 back over the other change (ZN-A-001).
  assert.equal(nsTtlRebase(OWN, moved, "03600"), "7200")
  // A text that does not read stays, so the check can name it.
  assert.equal(nsTtlRebase(OWN, moved, "x"), "x")
})

test("nsTtlSaveBody: after an unknown outcome the same body goes again, also to a read that holds it", () => {
  assert.deepEqual(nsTtlSaveBody(OWN, "", null), { ns_ttl: null })
  const sent: NsTtlBody = { ns_ttl: null }
  assert.deepEqual(nsTtlSaveBody(INHERITED, "", sent), sent)
})

test("nsTtlStep: a save closes the drawer with its own toast, which links to the revision", () => {
  assert.deepEqual(nsTtlStep({ kind: "saved", answer: APPLIED }, "home.arpa"), {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.nsTtl.saved", values: { name: "home.arpa", revision: 45 } },
      revision: 45,
    },
    leave: false,
  })
})

test("nsTtlStep: a refusal of ns_ttl shows under the field, and any other refusal above it", () => {
  const range = problem(422, "/problems/invalid-configuration", { setting: "ns_ttl" })
  assert.deepEqual(nsTtlStep({ kind: "refused", problem: range, replay: false }, "home.arpa"), {
    kind: "form",
    problem: range,
    onField: true,
  })
  const bare = problem(422, "/problems/invalid-configuration")
  assert.deepEqual(nsTtlStep({ kind: "refused", problem: bare, replay: false }, "home.arpa"), {
    kind: "form",
    problem: bare,
    onField: false,
  })
  // A replay holds the first refusal in its detail, so it shows above the field.
  assert.deepEqual(nsTtlStep({ kind: "refused", problem: range, replay: true }, "home.arpa"), {
    kind: "form",
    problem: range,
    onField: false,
  })
  const denied = problem(403, "/problems/forbidden")
  assert.deepEqual(nsTtlStep({ kind: "failed", problem: denied }, "home.arpa"), {
    kind: "form",
    problem: denied,
    onField: false,
  })
})

test("nsTtlStep: a move, a frozen zone, a zone that is gone, an unknown outcome and an abort act as in the transfers", () => {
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

test("the key of a save of ns_ttl stays after an unknown outcome, and goes after a refusal", () => {
  const body: NsTtlBody = { ns_ttl: 600 }
  const sent = { key: keyFor(null, body), body }
  const unknown: SentOutcome<Applied> = { kind: "unknown", problem: problem(0, "console/network") }
  assert.equal(keyFor(transfersPendingAfter(unknown, sent), body), sent.key)
  const refused: SentOutcome<Applied> = { kind: "refused", problem: problem(422, "x"), replay: false }
  assert.notEqual(keyFor(transfersPendingAfter(refused, sent), body), sent.key)
})
