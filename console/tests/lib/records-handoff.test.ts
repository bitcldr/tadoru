import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../lib/api/zones.ts"
import {
  forOwner,
  given,
  handoffStep,
  type HandoffState,
  type RecordsHanded,
  released,
} from "../../lib/records-handoff.ts"

const HANDED: RecordsHanded = { zone: "lab", lines: ["www.lab.test. 300 IN A 192.0.2.80"] }

function zone(parts: Partial<ZoneRow> = {}): ZoneRow {
  return { id: "lab", name: "lab.test.", kind: "primary", enabled: true, state: "dynamic", ...parts }
}

test("a log out drops the lines, so the same account that logs in again does not get them back", () => {
  let state: HandoffState = given("alice", HANDED)
  assert.equal(forOwner(state, "alice"), state)
  state = forOwner(state, null)
  assert.equal(state, null)
  state = forOwner(state, "alice")
  assert.equal(state, null)
})

test("another account does not see the lines, and a hand-over with no session holds nothing", () => {
  assert.equal(forOwner(given("alice", HANDED), "bob"), null)
  assert.equal(given(null, HANDED), null)
})

test("the release of an older hand-over keeps a newer one", () => {
  const newer: RecordsHanded = { zone: "lab", lines: ["mail.lab.test. 300 IN A 192.0.2.25"] }
  const state = given("alice", newer)
  assert.equal(released(state, HANDED), state)
  assert.equal(released(state, newer), null)
  assert.equal(released(null, newer), null)
})

test("the page takes the lines of its own zone once, after the zone loaded, where the role can change records", () => {
  assert.deepEqual(handoffStep(HANDED, null, "lab", zone(), false, "operator"), { kind: "take", handed: HANDED })
  assert.deepEqual(handoffStep(HANDED, HANDED, "lab", zone(), false, "operator"), { kind: "wait" })
  assert.deepEqual(handoffStep(HANDED, null, "other", zone(), false, "operator"), { kind: "wait" })
  assert.deepEqual(handoffStep(null, null, "lab", zone(), false, "operator"), { kind: "wait" })
  assert.deepEqual(handoffStep(HANDED, null, "lab", null, false, "operator"), { kind: "wait" })
  const newer: RecordsHanded = { zone: "lab", lines: [] }
  assert.deepEqual(handoffStep(newer, HANDED, "lab", zone(), false, "admin"), { kind: "take", handed: newer })
})

test("the page lets the lines go, with the reason, for a zone that cannot take them", () => {
  const refused = (parts: Partial<ZoneRow>, role: "viewer" | "operator" = "operator", gone = false) =>
    handoffStep(HANDED, null, "lab", gone ? null : zone(parts), gone, role)
  assert.deepEqual(refused({ state: "frozen" }), { kind: "refuse", handed: HANDED, why: "frozen" })
  assert.deepEqual(refused({ enabled: false }), { kind: "refuse", handed: HANDED, why: "off" })
  assert.deepEqual(refused({ kind: "stub", state: "static" }), { kind: "refuse", handed: HANDED, why: "kind" })
  assert.deepEqual(refused({}, "viewer"), { kind: "refuse", handed: HANDED, why: "role" })
  assert.deepEqual(refused({}, "operator", true), { kind: "refuse", handed: HANDED, why: "gone" })
})
