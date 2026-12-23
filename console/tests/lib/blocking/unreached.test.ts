import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import { failureLines, unreachedPhrase } from "../../../lib/blocking/unreached.ts"
import { laterWord, readFixture } from "../../helpers.ts"

type EmptyList = NonNullable<NonNullable<Health["blocking"]>["empty"]>[number]

// A list that the server held to a public address, as an operator reads it in the health: the words
// of the server for its kind.
const INSIDE: EmptyList = {
  id: "nas",
  state: "unreachable",
  problem: "the list is at an address inside this network",
  unreached: "inside",
}
const KIND = { key: "blocklists.unreached.inside", values: { kind: "inside" } }

test("unreachedPhrase has words for each kind of the schema, and other for a kind it does not know", () => {
  const schema = readFixture().components?.schemas?.UnreachedKind as { enum?: unknown[] } | undefined
  const kinds = (schema?.enum ?? []).filter((kind) => typeof kind === "string")
  assert.equal(kinds.length, 11)
  for (const kind of kinds) {
    assert.deepEqual(unreachedPhrase({ unreached: kind }), { key: `blocklists.unreached.${kind}`, values: { kind } })
  }
  const later = { ...INSIDE, unreached: laterWord<EmptyList["unreached"]>("tunnel") }
  assert.deepEqual(unreachedPhrase(later), { key: "blocklists.unreached.other", values: { kind: "tunnel" } })
  assert.equal(unreachedPhrase({ problem: "3 rules" }), null)
  assert.equal(unreachedPhrase(undefined), null)
})

test("failureLines gives the kind to every role, and the text of the server under it to an admin alone", () => {
  assert.deepEqual(failureLines(INSIDE, "operator"), [KIND])
  assert.deepEqual(failureLines(INSIDE, "viewer"), [KIND])
  assert.deepEqual(failureLines(INSIDE, "admin"), [KIND, INSIDE.problem])
  // Before the session is known, the role reads as one that is not an admin.
  assert.deepEqual(failureLines(INSIDE, null), [KIND])
  // A kind with no text, which no server sends now, gives the kind alone to an admin.
  assert.deepEqual(failureLines({ ...INSIDE, problem: null }, "admin"), [KIND])
})

test("a list with no kind gives the text of the server to every role, and a list with no text gives nothing", () => {
  const refused: EmptyList = { id: "tiny", state: "refused", problem: "3 rules" }
  for (const role of ["admin", "operator", "viewer", null] as const) {
    assert.deepEqual(failureLines(refused, role), ["3 rules"])
    // A list that no pass has read yet, and one whose last pass worked but holds nothing.
    const fresh: EmptyList = { id: "new" }
    const blank: EmptyList = { id: "blank", state: "read", problem: "" }
    assert.deepEqual(failureLines(fresh, role), [])
    assert.deepEqual(failureLines(blank, role), [])
  }
})
