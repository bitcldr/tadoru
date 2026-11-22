// docs/07-parity/02-forwarders.md, "The read": GET /api/forwarders/catalog, the public forwarders
// of the picker.
import assert from "node:assert/strict"
import { test } from "node:test"

import { readForwarderCatalog } from "../../../lib/api/forwarders.ts"
import { followsSignal, headersOf, heldFetch, json, problem, stubFetch } from "../../helpers.ts"

// A shortened copy of the profile of the example of the route in manual/server/api.md of the server,
// with two of its four addresses. A plain entry has its port, as the server writes it.
const PROFILE = {
  id: "cloudflare",
  operator: "Cloudflare",
  service: "1.1.1.1",
  filters: [],
  dnssec: "yes",
  ecs: "no",
  entries: [
    { transport: "udp", entries: ["1.1.1.1:53", "1.0.0.1:53"] },
    { transport: "tls", entries: ["tls://one.one.one.one (1.1.1.1, 1.0.0.1)"] },
  ],
  privacy: "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/",
  homepage: "https://developers.cloudflare.com/1.1.1.1/",
  as_of: "2026-11-15",
  in_use: ["tls"],
}

test("readForwarderCatalog sends GET /api/forwarders/catalog with Accept JSON and gives the profiles", async () => {
  const { calls, send } = stubFetch(() => json([PROFILE]))
  const result = await readForwarderCatalog(undefined, send)
  assert.equal(calls.length, 1)
  assert.equal(calls[0]?.url, "/api/forwarders/catalog")
  assert.equal(calls[0]?.init.method, "GET")
  assert.equal(headersOf(calls[0]).get("accept"), "application/json")
  assert.deepEqual(result, { ok: true, data: [PROFILE], etag: undefined })
})

for (const [status, type] of [
  [429, "/problems/busy"],
  [500, "/problems/500"],
] as const) {
  test(`readForwarderCatalog gives the problem of a ${status}`, async () => {
    const { send } = stubFetch(() => problem(status, { type, title: "No catalog", detail: "Try later." }))
    const result = await readForwarderCatalog(undefined, send)
    assert.ok(!result.ok)
    assert.equal(result.problem.status, status)
    assert.equal(result.problem.type, type)
    assert.equal(result.problem.detail, "Try later.")
  })
}

test("readForwarderCatalog passes its signal to fetch", async () => {
  const { nextCall, send } = heldFetch()
  const controller = new AbortController()
  void readForwarderCatalog(controller.signal, send)
  assert.ok(followsSignal(await nextCall(), controller))
})
