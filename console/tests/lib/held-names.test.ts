// The rules of the names that give no answer because of their signing, lib/held-names.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../lib/api/zones.ts"
import { heldNames, isDecidable, type WithheldName } from "../../lib/held-names.ts"
import { english, laterWord, readFixture } from "../helpers.ts"

const zone = (id: string, name: string, enabled: boolean, kind: ZoneRow["kind"] = "primary") =>
  ({ id, name, kind, enabled }) as ZoneRow
const held = (reason: WithheldName["reason"], name = "example.org."): WithheldName => ({ name, reason })
const REASONS = (readFixture() as unknown as { components: { schemas: { SigningStopCode: { enum: string[] } } } })
  .components.schemas.SigningStopCode.enum as WithheldName["reason"][]

test("each reason of the API document has its words, and a later one shows its word", () => {
  assert.ok(REASONS.length > 0)
  for (const reason of REASONS) {
    const [name] = heldNames([held(reason)], [])
    assert.deepEqual(name?.why, { key: `zones.held.why.${reason}`, values: {} })
    assert.equal(typeof english(`zones.held.why.${reason}`), "string", reason)
  }
  const [later] = heldNames([held(laterWord("signing_moved"))], [])
  assert.deepEqual(later?.why, { key: "zones.held.why.newer", values: { reason: "signing_moved" } })
  assert.equal(later?.step, "log")
})

test("only a name with no zone asks an administrator to decide, and only for two reasons", () => {
  const steps = Object.fromEntries(REASONS.map((reason) => [reason, heldNames([held(reason)], [])[0]?.step]))
  assert.deepEqual(steps, {
    signing_held: "decide",
    signed_before: "decide",
    signing_owed: "retries",
    signing_lost: "log",
    signing_files: "log",
    waits_for_signature: "log",
    not_served: "log",
    other: "log",
  })
})

test("a zone that is turned off is the way out for each reason, and never a decision", () => {
  for (const reason of [...REASONS, laterWord<WithheldName["reason"]>("signing_moved")]) {
    const [name] = heldNames([held(reason, "Example.ORG.")], [zone("ex", "example.org.", false)])
    assert.deepEqual([name?.name, name?.step, name?.zone], ["Example.ORG", "off", "ex"], reason)
  }
})

test("a zone above or below the name is not its zone", () => {
  const near = [zone("up", "org.", false), zone("down", "www.example.org.", false)]
  assert.deepEqual([heldNames([held("signed_before")], near)[0]?.step], ["decide"])
})

test("a zone that is on and a list that did not read give no decision", () => {
  const [on] = heldNames([held("signing_held")], [zone("ex", "example.org.", true)])
  assert.deepEqual([on?.step, on?.zone], ["on", "ex"])
  const [unread] = heldNames([held("signing_held")], null)
  assert.deepEqual([unread?.step, unread?.zone], ["unread", undefined])
})

test("a stub and a local root are not the zone that was signed, on or off", () => {
  for (const enabled of [true, false]) {
    const [stub] = heldNames([held("signed_before")], [zone("st", "example.org.", enabled, "stub")])
    assert.deepEqual([stub?.step, stub?.zone], ["stub", undefined], String(enabled))
    const [root] = heldNames([held("signing_held", ".")], [zone("root", ".", enabled, "local_root")])
    assert.deepEqual([root?.step, root?.zone], ["localRoot", undefined], String(enabled))
  }
  // The server tries this step again by itself, so nobody decides.
  const [owed] = heldNames([held("signing_owed")], [zone("st", "example.org.", true, "stub")])
  assert.deepEqual([owed?.step, owed?.zone], ["retries", undefined])
})

test("a stub does not hide a primary of the same name", () => {
  for (const enabled of [true, false]) {
    const both = [zone("a-stub", "example.org.", true, "stub"), zone("ex", "example.org.", enabled)]
    const [name] = heldNames([held("signed_before")], both)
    assert.deepEqual([name?.step, name?.zone], [enabled ? "on" : "off", "ex"])
  }
})

test("the words bring the zone back first, and the way to give the name up names the trust anchors", () => {
  const back = String(english("zones.held.step.decide"))
  assert.match(back, /bring it back with its \[signing\] table and its key file/)
  assert.match(back, /Do not delete its DS record then/)
  assert.doesNotMatch(back, /first delete/)
  const up = String(english("zones.held.giveUp"))
  assert.match(up, /^To give the name up, first delete its DS record/)
  assert.match(up, /each trust anchor for it in your resolvers/)
  assert.match(String(english("overview.health.help.held.decide")), /bring the zone back, or give the name up/)
})

test("the words for a stub and a local root name no command", () => {
  for (const key of ["zones.held.step.stub", "zones.held.step.localRoot", "overview.health.help.held.stub"]) {
    const text = String(english(key))
    assert.match(text, /still holds the name back/, key)
    assert.doesNotMatch(text, /command|[Tt]urn it on/, key)
  }
})

test("the help of the clock names both waits", () => {
  const text = String(english("overview.health.help.signingClock.no-time-witness"))
  assert.match(text, /The wait before the signing of a zone can stop does not end either/)
})

test("the root zone keeps its dot", () => {
  const [root] = heldNames([held("signing_held", ".")], [zone("root", ".", false)])
  assert.deepEqual([root?.name, root?.zone], [".", "root"])
})

test("an administrator decides only where no zone can bring the name back", () => {
  const steps = (reason: WithheldName["reason"], zones: ZoneRow[] | null) =>
    heldNames([held(reason)], zones).map((name) => isDecidable(name))[0]
  assert.equal(steps("signed_before", []), true)
  assert.equal(steps("signing_held", [zone("st", "example.org.", true, "stub")]), true)
  for (const enabled of [true, false])
    assert.equal(steps("signed_before", [zone("ex", "example.org.", enabled)]), false)
  assert.equal(steps("signed_before", null), false)
  assert.equal(steps("signing_owed", []), false)
  assert.equal(steps(laterWord("moon"), []), false)
})
