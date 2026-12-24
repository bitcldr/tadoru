// The rules of "Edit" of the panel "Members" of a secondary catalog: features/zones/catalog/scope.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  limitError,
  scopeBody,
  scopeClash,
  scopeEdited,
  scopeInputs,
  scopeLines,
  scopePlace,
  type ScopeRead,
  scopeRebase,
  scopeReview,
  scopeStep,
} from "../../../../features/zones/catalog/scope.ts"

const READ: ScopeRead = {
  names: ["partner.example", "corp.example"],
  limit: 50,
  members: ["a.partner.example", "b.partner.example", "c.corp.example", "corp.example"],
  builtIn: [],
}
const keys = (read: ScopeRead, body: object) => scopeLines(read, body).map(({ key }) => key.replace("zones.made.", ""))

test("the body holds the settings that changed alone", () => {
  const inputs = scopeInputs(READ)
  assert.deepEqual(inputs, { names: "partner.example\ncorp.example", limit: "50" })
  assert.deepEqual(scopeBody(READ, inputs), {})
  assert.deepEqual(scopeBody(READ, { ...inputs, names: " partner.example \n\n" }), {
    member_names: ["partner.example"],
  })
  assert.deepEqual(scopeBody(READ, { ...inputs, limit: " 20 " }), { max_members: 20 })
  // No name at all goes to the server, which says why it refuses the list.
  assert.deepEqual(scopeBody(READ, { ...inputs, names: "" }), { member_names: [] })
})

test("an empty limit takes the setting out, and is no change where the limit is the default already", () => {
  assert.deepEqual(scopeBody(READ, { ...scopeInputs(READ), limit: "" }), {})
  const read = { ...READ, limit: 20 }
  const body = scopeBody(read, { ...scopeInputs(read), limit: "" })
  assert.deepEqual(body, { max_members: null })
  assert.deepEqual(scopeReview(read, body), [{ old: { row: "limit", limit: 20 }, new: { row: "limit", limit: 50 } }])
})

test("a limit that is no whole number is an edit with an error, and the server checks the range", () => {
  for (const limit of ["ten", "1.5", "-1"]) {
    const inputs = { ...scopeInputs(READ), limit }
    assert.equal(limitError(inputs)?.key, "zones.newSecondaryCatalog.maxMembersNumber")
    assert.equal(scopeEdited(READ, inputs), true)
  }
  for (const limit of ["", "0", "201"]) assert.equal(limitError({ ...scopeInputs(READ), limit }), null)
  assert.equal(scopeEdited(READ, scopeInputs(READ)), false)
})

test("the review names each setting that the body changes, with its old value from the read", () => {
  assert.deepEqual(scopeReview(READ, { member_names: ["corp.example"], max_members: 3 }), [
    { old: { row: "names", names: READ.names }, new: { row: "names", names: ["corp.example"] } },
    { old: { row: "limit", limit: 50 }, new: { row: "limit", limit: 3 } },
  ])
  // Another change landed the same value first.
  assert.deepEqual(scopeReview({ ...READ, limit: 3 }, { max_members: 3 }), [])
})

test("the review counts the members that no new name covers, on a label boundary", () => {
  assert.deepEqual(scopeLines(READ, { member_names: ["partner.example"] }), [
    { key: "zones.made.scope.deletes", values: { count: 2 } },
  ])
  assert.deepEqual(scopeLines(READ, { member_names: ["Partner.Example.", "corp.example"] }), [])
  assert.deepEqual(scopeLines(READ, { member_names: ["ner.example", "corp.example"] }), [
    { key: "zones.made.scope.deletes", values: { count: 2 } },
  ])
  // Names that stay say nothing of a member that the next sync deletes anyway.
  assert.deepEqual(scopeLines({ ...READ, members: ["old.example"] }, { max_members: 9 }), [])
})

test("a sync waits for a release where it deletes at least 3 members and more than half", () => {
  const read = (count: number, out: number): ScopeRead => ({
    ...READ,
    members: Array.from({ length: count }, (_, at) => (at < out ? `m${at}.corp.example` : `m${at}.partner.example`)),
  })
  const body = { member_names: ["partner.example"] }
  assert.deepEqual(keys(read(2, 2), body), ["scope.deletes"])
  assert.deepEqual(keys(read(6, 3), body), ["scope.deletes"])
  assert.deepEqual(keys(read(5, 3), body), ["scope.deletes", "scope.waits"])
})

test("a limit below the members that stay deletes none, and the review says so", () => {
  assert.deepEqual(scopeLines(READ, { max_members: 3 }), [{ key: "zones.made.scope.overLimit", values: { count: 4 } }])
  assert.deepEqual(scopeLines(READ, { max_members: 4 }), [])
  // The members that the new names delete do not count.
  assert.deepEqual(keys(READ, { member_names: ["partner.example"], max_members: 2 }), ["scope.deletes"])
  assert.deepEqual(keys({ ...READ, members: READ.members }, { max_members: null }), [])
})

test("a new dot takes every name, so no member goes", () => {
  assert.deepEqual(keys(READ, { member_names: ["."] }), ["everyName"])
  assert.deepEqual(keys({ ...READ, names: [".", "corp.example"] }, { member_names: ["."] }), [])
})

test("a member in a zone that the server answers itself stays only with a name in that zone", () => {
  const read = { ...READ, members: ["5.10.In-Addr.arpa"], builtIn: ["localhost", "10.in-addr.arpa"] }
  const gone = [
    { key: "zones.made.scope.deletesNotKept", values: { count: 1 } },
    { key: "zones.made.scope.builtIn", values: { zone: "10.in-addr.arpa" } },
  ]
  for (const name of ["5.10.in-addr.arpa", "10.in-addr.arpa", "10.IN-ADDR.ARPA."]) {
    assert.deepEqual(scopeLines(read, { member_names: [name] }), [], name)
  }
  assert.deepEqual(scopeLines(read, { member_names: ["in-addr.arpa"] }), gone)
  assert.deepEqual(scopeLines(read, { member_names: ["."] }), [{ key: "zones.made.everyName", values: {} }, ...gone])
  // A name in the zone that is not above the member does not keep it, and beside it a wider name does not either.
  assert.deepEqual(scopeLines(read, { member_names: [".", "6.10.in-addr.arpa"] }).slice(1), gone)
  assert.deepEqual(keys(read, { member_names: [".", "10.in-addr.arpa"] }), ["everyName"])
  // The zone itself is a member that its own name keeps.
  const apex = { ...read, members: ["10.in-addr.arpa"] }
  assert.deepEqual(keys(apex, { member_names: ["10.in-addr.arpa"] }), [])
  assert.deepEqual(keys(apex, { member_names: ["arpa"] }), ["scope.deletesNotKept", "scope.builtIn"])
})

test("no name keeps a member above a zone that the server answers itself", () => {
  const read = { ...READ, members: ["in-addr.arpa", "corp.example"], builtIn: ["10.in-addr.arpa."] }
  for (const name of [".", "in-addr.arpa"]) {
    assert.deepEqual(scopeLines(read, { member_names: [name, "corp.example"] }).slice(-2), [
      { key: "zones.made.scope.deletesNotKept", values: { count: 1 } },
      { key: "zones.made.scope.builtIn", values: { zone: "10.in-addr.arpa." } },
    ])
  }
})

test("a member that no name covers counts with no word of the zones of the server, and both kinds count together", () => {
  const read = { ...READ, builtIn: ["10.in-addr.arpa"] }
  assert.deepEqual(keys(read, { member_names: ["partner.example"] }), ["scope.deletes"])
  const mixed = { ...read, members: ["1.10.in-addr.arpa", "2.10.in-addr.arpa", "corp.example", "a.partner.example"] }
  assert.deepEqual(scopeLines(mixed, { member_names: ["arpa", "partner.example"], max_members: 1 }), [
    { key: "zones.made.scope.deletesNotKept", values: { count: 3 } },
    { key: "zones.made.scope.waits", values: {} },
    { key: "zones.made.scope.builtIn", values: { zone: "10.in-addr.arpa" } },
  ])
})

test("a new read moves the setting that the user did not change", () => {
  const next = { ...READ, names: ["new.example"], limit: 9 }
  const typed = { ...scopeInputs(READ), limit: "20" }
  assert.deepEqual(scopeRebase(READ, next, typed), { names: "new.example", limit: "20" })
  assert.deepEqual(scopeRebase(READ, next, { names: "mine.example", limit: "50" }), {
    names: "mine.example",
    limit: "9",
  })
})

test("a new read with the same settings leaves the text as typed", () => {
  const typed = { names: "partner.example\ncorp.example\n", limit: " 50" }
  assert.deepEqual(scopeRebase(READ, { ...READ }, typed), typed)
  // The read that moves one setting leaves the text of the other one.
  assert.deepEqual(scopeRebase(READ, { ...READ, limit: 9 }, typed), { ...typed, limit: "9" })
  assert.deepEqual(scopeRebase(READ, { ...READ, names: ["new.example"] }, typed), { ...typed, names: "new.example" })
})

test("a refusal goes under the field of its setting, and any other one above the fields", () => {
  const at = (setting: string | undefined, status = 422) =>
    scopePlace({ type: "/problems/x", title: "x", status, ...(setting === undefined ? {} : { setting }) })
  assert.equal(at("member_names"), "names")
  assert.equal(at("member_names[1]"), "names")
  assert.equal(at("max_members"), "limit")
  assert.equal(at("member.primaries"), "above")
  assert.equal(at(undefined), "above")
  assert.equal(at("max_members", 409), "above")
})

test("the step of a save closes with its toast, and a replay shows above the fields", () => {
  const saved = scopeStep({ kind: "saved", answer: { command: "a", revision: 8, warnings: [] } }, "cat.example")
  assert.deepEqual(saved, {
    kind: "close",
    notice: {
      kind: "saved",
      phrase: { key: "zones.made.scope.saved", values: { name: "cat.example", revision: 8 } },
      revision: 8,
    },
    leave: false,
  })
  const problem = { type: "/problems/x", title: "x", status: 422, setting: "max_members" }
  assert.deepEqual(scopeStep({ kind: "refused", problem, replay: false }, "c"), {
    kind: "form",
    problem,
    place: "limit",
  })
  assert.deepEqual(scopeStep({ kind: "refused", problem, replay: true }, "c"), {
    kind: "form",
    problem,
    place: "above",
  })
})

test("a newer read clashes where it holds another value for a setting that the user changed", () => {
  const names = { ...scopeInputs(READ), names: "partner.example" }
  const limit = { ...scopeInputs(READ), limit: "10" }
  const otherNames = { ...READ, names: ["corp.example"] }
  const otherLimit = { ...READ, limit: 30 }
  assert.equal(scopeClash(READ, otherNames, names), true)
  assert.equal(scopeClash(READ, otherLimit, names), false)
  assert.equal(scopeClash(READ, otherLimit, limit), true)
  assert.equal(scopeClash(READ, otherNames, limit), false)
  assert.equal(scopeClash(READ, { ...READ, limit: 10 }, limit), false)
  assert.equal(scopeClash(READ, { ...READ, names: ["partner.example"] }, names), false)
})
