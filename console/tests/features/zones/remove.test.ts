import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../../lib/api/zones.ts"
import { afterZoneRead, freezeLoss, menuRights } from "../../../features/zones/remove.ts"
import { sessionOf } from "../../helpers.ts"

const ZONE = { id: "home-arpa", name: "home.arpa." } as ZoneRow

test("a read with a tag opens the question", () => {
  assert.deepEqual(afterZoneRead({ ok: true, data: ZONE, etag: '"3.ab"' }, "home.arpa"), {
    kind: "ask",
    tag: '"3.ab"',
    members: 0,
    listed: false,
  })
})

test("the question knows from the same read whether a catalog zone lists the zone", () => {
  const read = afterZoneRead({ ok: true, data: { ...ZONE, member_of: "catalog" }, etag: '"3.ab"' }, "home.arpa")
  assert.deepEqual(read, { kind: "ask", tag: '"3.ab"', members: 0, listed: true })
})

test("the question of a secondary catalog takes the count of its members from the same read", () => {
  const row = (catalog: object) =>
    ({ ok: true, data: { ...ZONE, catalog } as unknown as ZoneRow, etag: '"3.ab"' }) as const
  const ask = { kind: "ask", tag: '"3.ab"', listed: false }
  assert.deepEqual(afterZoneRead(row({ state: "valid", members: [{}, {}] }), "home.arpa"), { ...ask, members: 2 })
  // A catalog zone of this server deletes no member.
  assert.deepEqual(afterZoneRead(row({ members: [{}, {}] }), "home.arpa"), { ...ask, members: 0 })
})

test("a removal names the serial of the freeze that went with the zone, and nothing where none did", () => {
  assert.deepEqual(freezeLoss({ dropped_freeze: 0 }), [{ key: "zones.removedFreeze", values: { serial: 0 } }])
  assert.deepEqual(freezeLoss({}), [])
})

test("a 404 says the zone is gone and reads the list again", () => {
  const problem = { type: "/problems/not-found", title: "x", status: 404 }
  assert.deepEqual(afterZoneRead({ ok: false, problem }, "home.arpa"), {
    kind: "toast",
    notice: { kind: "info", phrase: { key: "zones.gone", values: { name: "home.arpa" } } },
    reload: true,
  })
})

test("another failure and an answer with no tag show the failed toast", () => {
  const problem = { type: "/problems/x", title: "x", status: 500 }
  const failure = afterZoneRead({ ok: false, problem }, "home.arpa")
  assert.deepEqual(failure, { kind: "toast", notice: { kind: "failed", problem }, reload: false })
  const untagged = afterZoneRead({ ok: true, data: ZONE, etag: undefined }, "home.arpa")
  assert.equal(untagged.kind, "toast")
})

// The server puts the files of each member that the catalog made into the removal of the catalog, and asks
// for the right to delete each of these zones.
test("the removal of a secondary catalog takes the right on each zone that it made", () => {
  const member = (name: string) => ({ zone: name, name, label: "m", groups: [], profile: null, leaving_to: null })
  const catalogOf = (...names: string[]) =>
    ({
      ...ZONE,
      name: "catalog.partner.example.",
      kind: "secondary_catalog",
      catalog: { state: "valid", members: names.map(member) },
    }) as unknown as ZoneRow
  const owner = (...zones: string[]) =>
    sessionOf("limited", { zones: zones.map((zone) => ({ zone, level: "delete" })) })
  const removes = (session: ReturnType<typeof owner>, zone: ZoneRow) => menuRights(session, zone).remove
  const both = catalogOf("a.partner.example.", "b.partner.example.")
  assert.equal(removes(owner(both.name), both), false)
  assert.equal(removes(owner(both.name, "a.partner.example"), both), false)
  assert.equal(removes(owner(both.name, "a.partner.example", "b.partner.example"), both), true)
  assert.equal(removes(owner("a.partner.example", "b.partner.example"), both), false)
  assert.equal(removes(owner(both.name), catalogOf()), true)
  assert.equal(removes(sessionOf("operator"), both), true)
  assert.equal(removes(sessionOf("limited", { sections: [{ section: "zones", level: "delete" }] }), both), true)
  // A row of the list names no member.
  const row = { kind: both.kind, name: both.name }
  assert.equal(menuRights(owner(both.name, "a.partner.example"), row).remove, false)
  assert.equal(menuRights(sessionOf("operator"), row).remove, true)
  // A catalog of this server keeps its members at its removal.
  assert.equal(menuRights(owner(both.name), { ...row, kind: "catalog" }).remove, true)
})
