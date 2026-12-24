import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneRow } from "../../../lib/api/zones.ts"
import { afterZoneRead } from "../../../features/zones/remove.ts"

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
