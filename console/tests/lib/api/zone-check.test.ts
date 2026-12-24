// The route of the dry run of a change of zone.toml: the same body and headers as the PATCH.
import assert from "node:assert/strict"
import { afterEach, test } from "node:test"

import { checkZoneChange } from "../../../lib/api/zone-check.ts"
import { changeZone } from "../../../lib/api/zones.ts"
import * as session from "../../../lib/session/store.ts"
import { headersOf, json, stubFetch } from "../../helpers.ts"

afterEach(() => {
  session.clear()
})

test("checkZoneChange sends what changeZone sends, to the check of the zone", async () => {
  session.set({ identity: { id: "1", user: "dana", role: "admin" }, csrf: "token-1" })
  const body = { "transfer.allow": [{ from: ["192.0.2.53"] }], notify: null }
  const guard = { ifMatch: '"7.zone"', idempotencyKey: "key-1" }
  const answer = { results_owed: false, revision: 7, unchanged: false, waits_for_restart: [], warnings: [] }
  const { calls, send } = stubFetch(() => json(answer))
  assert.deepEqual(await checkZoneChange("home", body, guard, send), { ok: true, data: answer, etag: undefined })
  await changeZone("home", body, guard, send)
  const [check, save] = calls
  assert.equal(check?.url, "/api/zones/home/check")
  assert.equal(check?.init.method, "POST")
  assert.deepEqual(JSON.parse(String(check?.init.body)), body)
  for (const name of ["if-match", "idempotency-key", "x-csrf-token", "content-type"]) {
    assert.equal(typeof headersOf(check).get(name), "string", name)
    assert.equal(headersOf(check).get(name), headersOf(save).get(name), name)
  }
})
