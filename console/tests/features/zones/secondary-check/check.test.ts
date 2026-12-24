// The rules of the panel "Connection to the primaries": features/zones/secondary-check/check.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  canChangeCheck,
  checkBody,
  checkClash,
  checkEdited,
  checkErrors,
  checkInputs,
  type CheckInputs,
  type CheckPlace,
  type CheckRead,
  checkRead,
  checkRebase,
  checkReview,
  checkStep,
  firstError,
  moveLines,
  RETURN_BODY,
  returnLines,
  returnStep,
  saveLines,
} from "../../../../features/zones/secondary-check/check.ts"
import type { SecondaryRow, ZoneRow } from "../../../../lib/api/zones.ts"

const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const NEXT_PIN = "Rk3v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="
const PRIMARY = "tls://ns1.corp.example (10.0.0.53)"

const OTHER = "quic://ns2.corp.example (10.0.0.54)"
const PLAIN = "10.0.0.53:53"

const READ: CheckRead = { primaries: [PRIMARY], pins: [PIN], clientCertificate: false, scope: "zone", forwards: false }
const PLAIN_READ: CheckRead = {
  primaries: [PLAIN],
  pins: null,
  clientCertificate: false,
  scope: "zone",
  forwards: false,
}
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

test("each secondary zone has the three settings, and a zone that copies nothing has none", () => {
  const read = { primaries: [PRIMARY], pins: [PIN], clientCertificate: true, scope: "zone", forwards: false }
  assert.deepEqual(checkRead(zone([PRIMARY])), read)
  assert.deepEqual(checkRead(zone([PRIMARY], { kind: "secondary_catalog" })), { ...read, scope: "catalog" })
  assert.deepEqual(checkRead(zone([PLAIN])), { ...read, primaries: [PLAIN] })
  assert.equal(checkRead({ ...zone([PRIMARY]), kind: "primary" }), null)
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

test("a change of one setting sends the three together, and no change sends nothing", () => {
  const inputs = checkInputs(READ)
  const all = { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: false }
  assert.deepEqual(checkBody(READ, inputs), {})
  // Space and empty lines change nothing.
  assert.equal(checkEdited(READ, { ...inputs, primaries: ` ${PRIMARY}\n\n`, pins: `\n  ${PIN} \n` }), false)
  assert.deepEqual(checkBody(READ, { ...inputs, primaries: OTHER }), { ...all, primaries: [OTHER] })
  assert.deepEqual(checkBody(READ, { ...inputs, pins: `${PIN}\n${NEXT_PIN}` }), {
    ...all,
    primary_pins: [PIN, NEXT_PIN],
  })
  assert.deepEqual(checkBody(READ, { ...inputs, pins: "" }), { ...all, primary_pins: null })
  assert.deepEqual(checkBody(READ, { ...inputs, clientCertificate: true }), {
    ...all,
    primary_client_certificate: true,
  })
})

test("a move to plain DNS takes out both other settings, and a move to TLS sets them", () => {
  assert.deepEqual(checkBody(READ, { primaries: PLAIN, pins: "", clientCertificate: false }), {
    primaries: [PLAIN],
    primary_pins: null,
    primary_client_certificate: null,
  })
  assert.deepEqual(checkBody(PLAIN_READ, { primaries: PRIMARY, pins: PIN, clientCertificate: false }), {
    primaries: [PRIMARY],
    primary_pins: [PIN],
    primary_client_certificate: false,
  })
})

test("a zone that stays on plain DNS sends its primaries alone, so the server can name the wrong one", () => {
  const body = checkBody(PLAIN_READ, { primaries: `${PLAIN}\n10.0.0.54`, pins: "", clientCertificate: false })
  assert.deepEqual(body, { primaries: [PLAIN, "10.0.0.54"] })
})

test("the switch of a member that takes its primaries from its catalog goes off as false, never as null", () => {
  const shown = { ...MEMBER, clientCertificate: true }
  assert.equal(checkBody(shown, { ...checkInputs(shown), clientCertificate: false }).primary_client_certificate, false)
  const chain = { ...MEMBER, pins: null }
  assert.equal(checkBody(chain, { ...checkInputs(chain), clientCertificate: true }).primary_pins, null)
})

test("a member that drops the pins of its catalog sends an empty list, which the server refuses", () => {
  assert.deepEqual(checkBody(MEMBER, { ...checkInputs(MEMBER), pins: "" }), {
    primaries: [PRIMARY],
    primary_pins: [],
    primary_client_certificate: false,
  })
})

const errorKeys = (read: CheckRead, change: Partial<CheckInputs>) =>
  Object.fromEntries(
    Object.entries(checkErrors(read, { ...checkInputs(read), ...change })).map(([place, { key }]) => [place, key]),
  )

test("a member of a catalog with pins needs one pin, and every other zone can have none", () => {
  const none = { pins: " \n" }
  assert.deepEqual(errorKeys(MEMBER, none), { pins: "zones.primaryCheck.memberNeedsPin" })
  assert.deepEqual(errorKeys({ ...MEMBER, pins: null }, none), {})
  for (const scope of ["zone", "catalog", "apart"] as const) assert.deepEqual(errorKeys({ ...READ, scope }, none), {})
})

test("a zone has 8 primaries and 8 pins at most, and one primary at least", () => {
  assert.deepEqual(errorKeys(READ, { primaries: `${PRIMARY}\n`.repeat(8), pins: `${PIN}\n`.repeat(8) }), {})
  const errors = checkErrors(READ, {
    primaries: `${PRIMARY}\n`.repeat(9),
    pins: `${PIN}\n`.repeat(9),
    clientCertificate: false,
  })
  assert.deepEqual(errors, {
    primaries: { key: "zones.primaryCheck.tooManyPrimaries", values: { most: 8 } },
    pins: { key: "zones.primaryCheck.tooManyPins", values: { most: 8 } },
  })
  assert.deepEqual(errorKeys(READ, { primaries: " \n" }), { primaries: "zones.primaryCheck.noPrimaries" })
})

test("the primaries use one transport, and plain ones take neither a pin nor the certificate", () => {
  const mixed = { primaries: "zones.primaryCheck.mixedPrimaries" }
  assert.deepEqual(errorKeys(READ, { primaries: `${PRIMARY}\n${PLAIN}` }), mixed)
  assert.deepEqual(errorKeys(READ, { primaries: PLAIN, clientCertificate: true }), {
    pins: "zones.newSecondary.plainPins",
    clientCertificate: "zones.newSecondary.plainCertificate",
  })
  assert.deepEqual(errorKeys(READ, { primaries: PLAIN, pins: "" }), {})
  assert.deepEqual(errorKeys(PLAIN_READ, { primaries: "quic://10.0.0.53" }), {})
})

test("a member keeps the transport of its catalog, also with primaries of its own", () => {
  for (const scope of ["inherits", "apart"] as const) {
    const plain = { ...PLAIN_READ, scope }
    assert.deepEqual(errorKeys(plain, { primaries: PRIMARY }), { primaries: "zones.primaryCheck.memberPlain" })
    assert.deepEqual(errorKeys(plain, { primaries: "10.0.0.54" }), {})
    const over = { ...READ, pins: null, scope }
    assert.deepEqual(errorKeys(over, { primaries: PLAIN }), { primaries: "zones.primaryCheck.memberEncrypted" })
    assert.deepEqual(errorKeys(over, { primaries: OTHER }), {})
  }
})

test("the focus goes to the first field with an error", () => {
  const error = { key: "k", values: {} }
  assert.equal(firstError({ clientCertificate: error, pins: error, primaries: error }), "primaries")
  assert.equal(firstError({ clientCertificate: error, pins: error }), "pins")
  assert.equal(firstError({ clientCertificate: error }), "clientCertificate")
  assert.equal(firstError({}), null)
})

const toPlain = { primaries: [PLAIN], primary_pins: null, primary_client_certificate: null }
const toTls = { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: false }

test("a catalog makes its members wait only where it ends on TLS or QUIC", () => {
  const reaches = "zones.primaryCheck.reachesMembers"
  const wait = "zones.primaryCheck.membersWait"
  const over = { ...READ, scope: "catalog" } as const
  const plain = { ...PLAIN_READ, scope: "catalog" } as const
  assert.deepEqual(saveLines(over, {}), [reaches, wait])
  assert.deepEqual(saveLines(over, { ...toTls, primaries: [OTHER] }), [reaches, wait])
  assert.deepEqual(saveLines(over, toPlain), [reaches])
  assert.deepEqual(saveLines(plain, {}), [reaches])
  assert.deepEqual(saveLines(plain, { primaries: ["10.0.0.54"] }), [reaches])
  assert.deepEqual(saveLines(plain, toTls), [reaches, wait])
})

test("a member that leaves its catalog reads of pins only where it has TLS or QUIC", () => {
  assert.deepEqual(saveLines(MEMBER, {}), ["zones.primaryCheck.leavesCatalog"])
  assert.deepEqual(saveLines({ ...PLAIN_READ, scope: "inherits" }, {}), ["zones.primaryCheck.leavesCatalogPlain"])
  for (const scope of ["zone", "apart"] as const) assert.deepEqual(saveLines({ ...READ, scope }, {}), [])
})

test("only a move to plain DNS loses the encryption", () => {
  assert.deepEqual(moveLines(READ, toPlain), ["zones.primaryCheck.losesEncryption"])
  assert.deepEqual(moveLines(READ, { primaries: [OTHER] }), [])
  assert.deepEqual(moveLines(PLAIN_READ, { primaries: ["10.0.0.54"] }), [])
  assert.deepEqual(moveLines(PLAIN_READ, toTls), [])
  assert.deepEqual(moveLines(READ, {}), [])
})

test("a move to TLS or QUIC stops the updates that a rule forwards", () => {
  const stops = ["zones.primaryCheck.stopsForwards"]
  assert.deepEqual(moveLines({ ...PLAIN_READ, forwards: true }, toTls), stops)
  assert.deepEqual(moveLines({ ...PLAIN_READ, forwards: true }, { primaries: ["10.0.0.54"] }), [])
  assert.deepEqual(moveLines({ ...READ, forwards: true }, { ...toTls, primaries: [OTHER] }), [])
  assert.deepEqual(moveLines({ ...READ, forwards: true }, toPlain), ["zones.primaryCheck.losesEncryption"])
  const withRules = (update_forward: SecondaryRow["update_forward"]) => {
    const { secondary } = zone([PLAIN])
    assert.ok(secondary)
    return checkRead({ kind: "secondary", secondary: { ...secondary, update_forward } })?.forwards
  }
  assert.equal(withRules([{ key: ["ddns.example"] }]), true)
  assert.equal(withRules([]), false)
  assert.equal(withRules(null), false)
})

test("a catalog that changes its transport names what can hold it back, and one that keeps it does not", () => {
  const one = "zones.primaryCheck.oneTransport"
  assert.deepEqual(moveLines({ ...PLAIN_READ, scope: "catalog" }, toTls), [one])
  assert.deepEqual(moveLines({ ...READ, scope: "catalog" }, toPlain), ["zones.primaryCheck.losesEncryption", one])
  assert.deepEqual(moveLines({ ...READ, scope: "catalog" }, { ...toTls, primaries: [OTHER] }), [])
  assert.deepEqual(moveLines({ ...PLAIN_READ, scope: "catalog" }, { primaries: ["10.0.0.54"] }), [])
})

test("the review has a line for each setting that changes, and none for a value that the read holds", () => {
  const body = { primaries: [PRIMARY], primary_pins: [PIN], primary_client_certificate: true }
  assert.deepEqual(checkReview(MEMBER, body), [
    { old: { row: "clientCertificate", on: false }, new: { row: "clientCertificate", on: true } },
  ])
  assert.deepEqual(checkReview(READ, { primaries: [PLAIN], primary_pins: null, primary_client_certificate: null }), [
    { old: { row: "primaries", primaries: [PRIMARY] }, new: { row: "primaries", primaries: [PLAIN] } },
    { old: { row: "pins", pins: [PIN], plain: false }, new: { row: "pins", pins: [], plain: true } },
  ])
  const on = { ...READ, pins: null, clientCertificate: true }
  const off = checkReview(on, { primaries: [PLAIN], primary_pins: null, primary_client_certificate: null }).at(-1)
  assert.deepEqual(off, { old: { row: "clientCertificate", on: true }, new: { row: "clientCertificate", on: false } })
})

test("a new read moves each setting that the user did not change", () => {
  const next = { ...READ, primaries: [OTHER], pins: [NEXT_PIN], clientCertificate: true }
  assert.deepEqual(checkRebase(READ, next, checkInputs(READ)), checkInputs(next))
  const typed = { primaries: "typed", pins: "typed", clientCertificate: false }
  assert.deepEqual(checkRebase(READ, next, typed), { ...typed, clientCertificate: true })
  const shown = { ...READ, clientCertificate: true }
  const off = { ...checkInputs(READ), clientCertificate: false }
  assert.deepEqual(checkRebase(shown, { ...shown, pins: [NEXT_PIN] }, off), { ...off, pins: NEXT_PIN })
})

test("a refusal shows under the field that its setting names", () => {
  const places: [string | undefined, CheckPlace][] = [
    ["primary_pins", "pins"],
    ["primary_pins[1]", "pins"],
    ["primary_client_certificate", "clientCertificate"],
    ["primaries", "primaries"],
    ["primaries[2]", "primaries"],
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
  assert.deepEqual(stay, { kind: "stay", problem: null, line: "moved", revision: null })
})

test("a newer read clashes where it holds another value for a setting that the user changed", () => {
  const pins = { ...checkInputs(READ), pins: NEXT_PIN }
  const primaries = { ...checkInputs(READ), primaries: OTHER }
  const certificate = { ...checkInputs(READ), clientCertificate: true }
  const noPins = { ...READ, pins: [] }
  assert.equal(checkClash(READ, noPins, pins), true)
  assert.equal(checkClash(READ, noPins, primaries), false)
  assert.equal(checkClash(READ, { ...READ, primaries: [PRIMARY, OTHER] }, primaries), true)
  assert.equal(checkClash(READ, { ...READ, pins: [NEXT_PIN] }, pins), false)
  // A switch has two values, so another change can bring only the value of the user.
  assert.equal(checkClash(READ, { ...READ, clientCertificate: true }, certificate), false)
})
