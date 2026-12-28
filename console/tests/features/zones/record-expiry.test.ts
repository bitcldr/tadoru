import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied } from "../../../lib/api/settings.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import {
  recordExpiryBody,
  recordExpiryOf,
  recordExpiryReview,
  recordExpiryStep,
  refusalWords,
  switchLine,
  switchWord,
} from "../../../features/zones/record-expiry.ts"
import { english } from "../../helpers.ts"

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

function problem(status: number, type: string, more: Partial<Problem> = {}): Problem {
  return { type, title: "Refused", status, ...more }
}

const APPLIED: Applied = { revision: 45, command: "api:1", warnings: [] }

test("recordExpiryOf gives the switch of a primary zone read by its id, and null for a read with none", () => {
  assert.equal(recordExpiryOf(zone({ record_expiry: true })), true)
  assert.equal(recordExpiryOf(zone({ record_expiry: false })), false)
  // The list leaves the key out, and a stub, a catalog zone and a secondary zone take none.
  assert.equal(recordExpiryOf(zone()), null)
  assert.equal(recordExpiryOf(zone({ kind: "stub" })), null)
  assert.equal(recordExpiryOf(zone({ kind: "catalog", record_expiry: false })), null)
})

test("the word and the line of the switch have a text for on and for off", () => {
  for (const on of [true, false]) {
    assert.equal(typeof english(switchWord(on).key), "string")
    assert.equal(typeof english(switchLine(on).key), "string")
  }
  assert.notEqual(switchLine(true).key, switchLine(false).key)
})

test("recordExpiryBody sends the new value only where the switch moved, and the body sent again after an unknown outcome", () => {
  assert.deepEqual(recordExpiryBody(false, false, null), {})
  assert.deepEqual(recordExpiryBody(false, true, null), { record_expiry: true })
  assert.deepEqual(recordExpiryBody(true, false, null), { record_expiry: false })
  // The read after an unknown outcome can hold the value that went. The same body goes again.
  assert.deepEqual(recordExpiryBody(true, true, { record_expiry: true }), { record_expiry: true })
})

test("recordExpiryReview gives the old and the new value, and no line for a body that changes nothing", () => {
  assert.deepEqual(recordExpiryReview(false, { record_expiry: true }), { old: false, new: true })
  assert.deepEqual(recordExpiryReview(true, { record_expiry: false }), { old: true, new: false })
  assert.equal(recordExpiryReview(true, { record_expiry: true }), null)
  assert.equal(recordExpiryReview(true, {}), null)
})

test("refusalWords gives the words of the console for expiry-past-on and expiry-held alone", () => {
  const pastOn = refusalWords(problem(422, "/problems/expiry-past-on", { setting: "record_expiry" }))
  const held = refusalWords(problem(422, "/problems/expiry-held", { setting: "record_expiry" }))
  assert.deepEqual(pastOn, { key: "zones.recordExpiry.pastOn", values: {} })
  assert.deepEqual(held, { key: "zones.recordExpiry.held", values: {} })
  assert.equal(typeof english(pastOn?.key ?? ""), "string")
  assert.equal(typeof english(held?.key ?? ""), "string")
  // A turn on while the clock gate does not trust the clock keeps the words of the server.
  assert.equal(refusalWords(problem(422, "/problems/invalid-configuration", { setting: "record_expiry" })), null)
})

test("recordExpiryStep: a save closes the drawer with its own toast, which links to the revision", () => {
  const step = recordExpiryStep({ kind: "saved", answer: APPLIED }, "home.arpa")
  assert.deepEqual(step, {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.recordExpiry.saved", values: { name: "home.arpa", revision: 45 } },
      revision: 45,
    },
    leave: false,
  })
  assert.equal(typeof english("zones.recordExpiry.saved"), "string")
})

test("recordExpiryStep: both refusals of the switch show under it, and a replay or another refusal above it", () => {
  for (const type of ["/problems/expiry-past-on", "/problems/expiry-held", "/problems/invalid-configuration"]) {
    const refused = problem(422, type, { setting: "record_expiry", detail: "names the records" })
    assert.deepEqual(recordExpiryStep({ kind: "refused", problem: refused, replay: false }, "home.arpa"), {
      kind: "form",
      problem: refused,
      onField: true,
    })
    // A replay holds the first refusal in its detail, so it shows above the switch.
    assert.deepEqual(recordExpiryStep({ kind: "refused", problem: refused, replay: true }, "home.arpa"), {
      kind: "form",
      problem: refused,
      onField: false,
    })
  }
  const apex = problem(422, "/problems/apex-ns-expiry", { setting: "zones" })
  assert.deepEqual(recordExpiryStep({ kind: "refused", problem: apex, replay: false }, "home.arpa"), {
    kind: "form",
    problem: apex,
    onField: false,
  })
})

test("recordExpiryStep: a move, a frozen zone, a zone that is gone, an unknown outcome and an abort act as in the transfers", () => {
  const stale = problem(409, "/problems/stale-revision", { current_revision: 46 })
  assert.deepEqual(recordExpiryStep({ kind: "conflict", problem: stale }, "home.arpa"), { kind: "moved", revision: 46 })
  const frozen = problem(409, "/problems/zone-frozen")
  assert.deepEqual(recordExpiryStep({ kind: "failed", problem: frozen }, "home.arpa"), {
    kind: "close",
    notice: { kind: "failedPhrase", phrase: { key: "zones.thawFirst", values: {} } },
    leave: false,
  })
  const left = recordExpiryStep({ kind: "failed", problem: problem(404, "/problems/not-found") }, "home.arpa")
  assert.ok(left.kind === "close" && left.leave)
  const denied = problem(403, "/problems/forbidden")
  assert.deepEqual(recordExpiryStep({ kind: "failed", problem: denied }, "home.arpa"), {
    kind: "form",
    problem: denied,
    onField: false,
  })
  const lost = problem(0, "console/network")
  assert.deepEqual(recordExpiryStep({ kind: "unknown", problem: lost }, "home.arpa"), {
    kind: "unknown",
    problem: lost,
  })
  assert.deepEqual(recordExpiryStep({ kind: "aborted" }, "home.arpa"), { kind: "aborted" })
})
