// 07-server-state.md, "Query keys": the reads of the Zones page and of the page of one zone.
import assert from "node:assert/strict"
import { test } from "node:test"

import { zoneQuery, zonesQuery } from "../../../features/zones/reads.ts"
import { makeQueryClient } from "../../../lib/api/query-client.ts"
import type { ZoneRow } from "../../../lib/api/zones.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

const ROW = { id: "home", name: "home.arpa.", kind: "primary", state: "loaded" } as unknown as ZoneRow

test("the list reads under its key, with the time of the read", async () => {
  const { calls, send } = stubFetch(() => json([ROW]))
  const query = zonesQuery(send, () => 5)
  assert.deepEqual(query.queryKey, ["zones", "list"])
  assert.deepEqual(await makeQueryClient().query(query), { data: [ROW], at: 5 })
  assert.equal(calls[0]?.url, "/api/zones")
})

test("one zone reads under its key, with the tag and the time of the read", async () => {
  const { calls, send } = stubFetch(() => json(ROW, 200, { etag: '"7.a"' }))
  const query = zoneQuery("home", send, () => 9)
  assert.deepEqual(query.queryKey, ["zones", "one", "home"])
  assert.deepEqual(await makeQueryClient().query(query), { data: ROW, at: 9, etag: '"7.a"' })
  assert.equal(calls[0]?.url, "/api/zones/home")
})

test("a zone that is gone throws its problem, so the page can say so", async () => {
  const { send } = stubFetch(() => problem(404, { type: "/problems/zone-not-found", title: "Gone" }))
  await assert.rejects(makeQueryClient().query(zoneQuery("home", send)), (error: { status: number }) => {
    return error.status === 404
  })
})
