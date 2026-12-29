// The read of the signing of one zone, lib/api/zone-signing.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import {
  chooseKey,
  readZoneSigning,
  signingRetryMs,
  startKeyChange,
  turnSigningOn,
} from "../../../lib/api/zone-signing.ts"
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

test("Sign zone sends the body and the key to the route of the zone, and no If-Match", async () => {
  const { calls, send } = stubFetch(() => json({ key: { outcome: "made" } }))
  const body = { enabled: true, algorithm: "ed25519", denial: "nsec3", signature_days: 40 } as const
  const result = await turnSigningOn("home", body, { idempotencyKey: "k1" }, send)
  assert.equal(result.ok, true)
  assert.equal(calls[0]?.url, "/api/zones/home/signing")
  const headers = new Headers(calls[0]?.init?.headers)
  assert.equal(calls[0]?.init?.method, "PUT")
  assert.equal(headers.get("idempotency-key"), "k1")
  assert.equal(headers.has("if-match"), false)
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), body)
})

test("Change the key sends the body and the key to the route of the change, and no If-Match", async () => {
  const { calls, send } = stubFetch(() => json({ tag: 9 }))
  const body = { role: "csk", key_file: "a".repeat(32) } as const
  const result = await startKeyChange("home", body, { idempotencyKey: "k1" }, send)
  assert.equal(result.ok, true)
  assert.equal(calls[0]?.url, "/api/zones/home/signing/rollover")
  const headers = new Headers(calls[0]?.init?.headers)
  assert.equal(calls[0]?.init?.method, "POST")
  assert.equal(headers.get("idempotency-key"), "k1")
  assert.equal(headers.has("if-match"), false)
  assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), body)
})

test("a choice in a key change sends its body to the route of its goal, and no If-Match", async () => {
  const body = { seen: "a".repeat(32), again: true }
  for (const goal of ["finish", "cancel"] as const) {
    const { calls, send } = stubFetch(() => json({ said: "Kept." }))
    const result = await chooseKey("home", goal, body, { idempotencyKey: "k1" }, send)
    assert.equal(result.ok, true)
    assert.equal(calls[0]?.url, `/api/zones/home/signing/rollover/${goal}`)
    const headers = new Headers(calls[0]?.init?.headers)
    assert.equal(calls[0]?.init?.method, "POST")
    assert.equal(headers.get("idempotency-key"), "k1")
    assert.equal(headers.has("if-match"), false)
    assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), body)
  }
})
