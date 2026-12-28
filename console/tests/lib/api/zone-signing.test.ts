// The read of the signing of one zone, lib/api/zone-signing.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import { readZoneSigning, signingRetryMs } from "../../../lib/api/zone-signing.ts"
import { json, stubFetch } from "../../helpers.ts"

const BUSY: Problem = { type: "/problems/signing-busy", title: "Busy", status: 503, retry_after: 3 }

test("the read asks the route of the zone", async () => {
  const { calls, send } = stubFetch(() => json({ zone: "home" }))
  const result = await readZoneSigning("home", undefined, send)
  assert.equal(result.ok, true)
  assert.equal(calls[0]?.url, "/api/zones/home/signing")
})

test("only the first signing-busy waits for one more read, for the time of the server and at most 10 seconds", () => {
  assert.equal(signingRetryMs(BUSY, 0), 3000)
  assert.equal(signingRetryMs({ ...BUSY, retry_after: undefined }, 0), 1000)
  assert.equal(signingRetryMs({ ...BUSY, retry_after: 3600 }, 0), 10_000)
  assert.equal(signingRetryMs(BUSY, 1), null)
  assert.equal(signingRetryMs({ ...BUSY, type: "/problems/accounts-busy" }, 0), null)
  assert.equal(signingRetryMs({ ...BUSY, status: 409 }, 0), null)
})
