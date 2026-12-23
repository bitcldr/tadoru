// The rules of the panel "Primaries over TLS or QUIC": features/zones/secondary-check/check.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  canChangeCheck,
  checkBody,
  checkEdited,
  checkError,
  checkInputs,
  type CheckPlace,
  type CheckRead,
  checkRead,
  checkRebase,
  checkReview,
  checkStep,
  RETURN_BODY,
  returnLines,
  returnStep,
} from "../../../../features/zones/secondary-check/check.ts"
import type { SecondaryRow, ZoneRow } from "../../../../lib/api/zones.ts"

const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const NEXT_PIN = "Rk3v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const PRIMARY = "tls://ns1.corp.example (10.0.0.53)"

const READ: CheckRead = { primaries: [PRIMARY], pins: [PIN], clientCertificate: false, scope: "zone" }
const MEMBER: CheckRead = { ...READ, scope: "inherits" }

function zone(primaries: string[], more: Partial<ZoneRow> = {}): Pick<ZoneRow, "kind" | "secondary" | "member"> {
  const secondary: SecondaryRow = {
    primaries,
    primary_pins: [PIN],
    primary_client_certificate: true,
    notify_from: null,
    update_forward: null,
  }
  return { kind: "secondary", secondary, ...more }
}

test("a zone with TLS or QUIC primaries has the two settings, and a zone with plain ones has none", () => {
  const read = { primaries: [PRIMARY], pins: [PIN], clientCertificate: true, scope: "zone" }
  assert.deepEqual(checkRead(zone([PRIMARY])), read)
  assert.deepEqual(checkRead(zone([PRIMARY], { kind: "secondary_catalog" })), { ...read, scope: "catalog" })
  assert.deepEqual(checkRead(zone(["quic://10.0.0.53"]))?.primaries, ["quic://10.0.0.53"])
  assert.equal(checkRead(zone(["10.0.0.53:53"])), null)
  assert.equal(checkRead(zone([PRIMARY], { kind: "local_root" })), null)
  assert.equal(checkRead({ kind: "secondary" }), null)
})

test("a member takes the settings of its catalog until its own file writes primaries", () => {
  const member = { groups: [], label: "abcd", profile: null }
  assert.equal(checkRead(zone([PRIMARY], { member: { ...member, set_here: ["query_from"] } }))?.scope, "inherits")
  assert.equal(checkRead(zone([PRIMARY], { member: { ...member, set_here: ["primaries"] } }))?.scope, "apart")
})

test("a viewer cannot change the settings", () => {
  assert.equal(canChangeCheck("viewer"), false)
  assert.equal(canChangeCheck(null), false)
  assert.equal(canChangeCheck("operator"), true)
  assert.equal(canChangeCheck("admin"), true)
})

test("the body has only the settings that changed", () => {
  const inputs = checkInputs(READ)
  assert.deepEqual(checkBody(READ, inputs), {})
  // Space and empty lines change nothing.
  assert.equal(checkEdited(READ, { ...inputs, pins: `\n  ${PIN} \n` }), false)
  assert.deepEqual(checkBody(READ, { ...inputs, pins: `${PIN}\n${NEXT_PIN}` }), { primary_pins: [PIN, NEXT_PIN] })
  assert.deepEqual(checkBody(READ, { ...inputs, pins: "" }), { primary_pins: null })
  assert.deepEqual(checkBody(READ, { ...inputs, clientCertificate: true }), { primary_client_certificate: true })
})

test("a member that takes its primaries from its catalog sends the three settings", () => {
  const inputs = checkInputs(MEMBER)
  assert.deepEqual(checkBody(MEMBER, inputs), {})
  assert.deepEqual(checkBody(MEMBER, { ...inputs, clientCertificate: true }), {
    primaries: [PRIMARY],
    primary_pins: [PIN],
    primary_client_certificate: true,
  })
  // Off goes as false: the server reads a null as the value of the catalog.
  const shown = { ...MEMBER, clientCertificate: true }
  assert.equal(checkBody(shown, { pins: PIN, clientCertificate: false }).primary_client_certificate, false)
  const chain = { ...MEMBER, pins: null }
  assert.equal(checkBody(chain, { pins: "", clientCertificate: true }).primary_pins, null)
})

test("a member that drops the pins of its catalog sends an empty list, which the server refuses", () => {
  assert.deepEqual(checkBody(MEMBER, { pins: "", clientCertificate: false }), {
    primaries: [PRIMARY],
    primary_pins: [],
    primary_client_certificate: false,
  })
})

test("a member of a catalog with pins needs one pin, and every other zone can have none", () => {
  const none = { pins: " \n", clientCertificate: false }
  assert.deepEqual(checkError(MEMBER, none), { key: "zones.primaryCheck.memberNeedsPin", values: {} })
  assert.equal(checkError({ ...MEMBER, pins: null }, none), null)
  for (const scope of ["zone", "catalog", "apart"] as const) assert.equal(checkError({ ...READ, scope }, none), null)
})

test("a zone has 8 pins at most", () => {
  const pins = (count: number) => ({ pins: `${PIN}\n`.repeat(count), clientCertificate: false })
  assert.equal(checkError(READ, pins(8)), null)
  assert.deepEqual(checkError(READ, pins(9)), { key: "zones.primaryCheck.tooManyPins", values: { most: 8 } })
})

test("the review has a line for each setting that changes, and none for a value that the read holds", () => {
  assert.deepEqual(checkReview(READ, { primary_pins: null }), [
    { old: { row: "pins", pins: [PIN] }, new: { row: "pins", pins: [] } },
  ])
  const body = { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: true }
  assert.deepEqual(checkReview(MEMBER, body), [
    { old: { row: "clientCertificate", on: false }, new: { row: "clientCertificate", on: true } },
  ])
})

test("a new read moves each setting that the user did not change", () => {
  const next = { ...READ, pins: [NEXT_PIN], clientCertificate: true }
  assert.deepEqual(checkRebase(READ, next, checkInputs(READ)), checkInputs(next))
  assert.deepEqual(checkRebase(READ, next, { pins: "typed", clientCertificate: false }), {
    pins: "typed",
    clientCertificate: true,
  })
  const shown = { ...READ, clientCertificate: true }
  assert.deepEqual(checkRebase(shown, { ...shown, pins: [NEXT_PIN] }, { pins: PIN, clientCertificate: false }), {
    pins: NEXT_PIN,
    clientCertificate: false,
  })
})

test("a refusal shows under the field that its setting names", () => {
  const places: [string | undefined, CheckPlace][] = [
    ["primary_pins", "pins"],
    ["primary_pins[1]", "pins"],
    ["primary_client_certificate", "clientCertificate"],
    ["primaries", "above"],
    [undefined, "above"],
  ]
  for (const [setting, place] of places) {
    const problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422, setting }
    const step = checkStep({ kind: "refused", problem, replay: false }, "corp.example")
    assert.deepEqual(step, { kind: "form", problem, place })
    // A replay holds the first refusal in its detail alone.
    const replay = checkStep({ kind: "refused", problem, replay: true }, "corp.example")
    assert.deepEqual(replay, { kind: "form", problem, place: "above" })
  }
})

test("a save closes the drawer with the toast of the panel", () => {
  const answer = { command: "api:9", revision: 9, warnings: [] }
  const step = checkStep({ kind: "saved", answer }, "corp.example")
  assert.equal(step.kind, "close")
  assert.deepEqual(step.kind === "close" && step.notice, {
    kind: "saved",
    phrase: { key: "zones.primaryCheck.saved", values: { name: "corp.example", revision: 9 } },
    revision: 9,
  })
})

test("the return sends null for the primaries, the pins and the certificate", () => {
  assert.deepEqual(RETURN_BODY, { primaries: null, primary_pins: null, primary_client_certificate: null })
})

test("the question of the return says what goes, what the check can lose, and which key stays", () => {
  const member = { groups: [], label: "abcd", profile: null }
  const replication = { transfer: null, notify: null, notify_key: null, primary_key: "own.key" }
  const partsOf = (primaries: string[], pins: string[] | null, set_here: string[]) => {
    const { secondary } = zone(primaries)
    assert.ok(secondary)
    const row = { made_by: "partner", replication, member: { ...member, set_here } }
    return returnLines({ ...row, secondary: { ...secondary, primary_pins: pins } })
  }
  const values = { catalog: "partner" }
  const first = { key: "zones.primaryCheck.returnDescription", values }
  const weaker = { key: "zones.primaryCheck.returnWeaker", values: {} }
  const key = { key: "zones.primaryCheck.returnKey", values: { key: "own.key" } }
  assert.deepEqual(partsOf([PRIMARY], [PIN], ["primaries"]), [first, weaker])
  assert.deepEqual(partsOf([PRIMARY], null, ["primaries"]), [first])
  assert.deepEqual(partsOf(["10.0.0.53:53"], null, ["primaries"]), [{ key: "zones.primaryCheck.returnPlain", values }])
  assert.deepEqual(partsOf([PRIMARY], [PIN], ["primaries", "primary_key"]), [first, weaker, key])
})

test("a return that landed closes the question with its own toast, and a stale read keeps it open", () => {
  const answer = { command: "api:9", revision: 9, warnings: [] }
  assert.deepEqual(returnStep({ kind: "saved", answer }, "corp.example", "partner"), {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.primaryCheck.returned", values: { name: "corp.example", catalog: "partner", revision: 9 } },
      revision: 9,
    },
    leave: false,
  })
  const stay = returnStep(
    { kind: "conflict", problem: { type: "/problems/stale-revision", status: 409, title: "Stale revision" } },
    "corp.example",
    "partner",
  )
  assert.deepEqual(stay, { kind: "stay", problem: null, line: "moved" })
})
