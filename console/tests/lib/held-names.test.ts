// The rules of the names that give no answer because of their signing, lib/held-names.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../lib/api/zones.ts"
import { heldNames, leaveCommand, type WithheldName } from "../../lib/held-names.ts"
import { english, laterWord, readFixture } from "../helpers.ts"

const zone = (id: string, name: string, enabled: boolean) => ({ id, name, kind: "primary", enabled }) as ZoneRow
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
    signing_lost: "restart",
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

test("the root zone keeps its dot", () => {
  const [root] = heldNames([held("signing_held", ".")], [zone("root", ".", false)])
  assert.deepEqual([root?.name, root?.zone], [".", "root"])
})

test("the command quotes a name that a shell can read as more than a name", () => {
  assert.equal(leaveCommand("example.org"), "tadoru zone signing override example.org --leave")
  assert.equal(leaveCommand("a$(x).org"), "tadoru zone signing override 'a$(x).org' --leave")
  assert.equal(leaveCommand("a'b.org"), "tadoru zone signing override 'a'\\''b.org' --leave")
  assert.equal(leaveCommand("a\\032b.org"), "tadoru zone signing override 'a\\032b.org' --leave")
})
