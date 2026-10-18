import assert from "node:assert/strict"
import { test } from "node:test"

import { consoleProblem, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import type { SettingsBody } from "../../../lib/api/settings.ts"
import type { Pending } from "../../../lib/settings/draft.ts"
import { keyFor, newKey, pendingAfter } from "../../../lib/settings/key.ts"

// Fills the bytes with 0, 1, 2, ... and then with the next number on each
// call, so each key is known and each call gives another key.
function counter() {
  let next = 0
  return (bytes: Uint8Array): Uint8Array => {
    bytes.forEach((_, index) => (bytes[index] = (next + index) % 256))
    next += 1
    return bytes
  }
}

const BODY: SettingsBody = { max_retries: 4, forwarders: ["1.1.1.1"] }

test("newKey gives 16 bytes in hexadecimal", () => {
  assert.equal(newKey(counter()), "000102030405060708090a0b0c0d0e0f")
  assert.match(newKey(), /^[0-9a-f]{32}$/)
  assert.notEqual(newKey(), newKey())
})

test("keyFor with no pending makes a new key", () => {
  assert.equal(keyFor(null, BODY, counter()), "000102030405060708090a0b0c0d0e0f")
})

test("keyFor with a pending of the same body keeps its key", () => {
  const pending: Pending = { key: "first", body: BODY }
  assert.equal(keyFor<SettingsBody>(pending, { max_retries: 4, forwarders: ["1.1.1.1"] }, counter()), "first")
  assert.equal(keyFor<SettingsBody>(pending, { forwarders: ["1.1.1.1"], max_retries: 4 }, counter()), "first")
})

test("keyFor with a pending of another body makes a new key", () => {
  const pending: Pending = { key: "first", body: BODY }
  const random = counter()
  assert.equal(
    keyFor<SettingsBody>(pending, { max_retries: 5, forwarders: ["1.1.1.1"] }, random),
    "000102030405060708090a0b0c0d0e0f",
  )
  assert.equal(keyFor<SettingsBody>(pending, { max_retries: 4 }, random), "0102030405060708090a0b0c0d0e0f10")
  assert.equal(
    keyFor<SettingsBody>(pending, { ...BODY, cache_bytes: 1024 }, random),
    "02030405060708090a0b0c0d0e0f1011",
  )
})

test("keyFor of a rollback keeps the key of the same revision", () => {
  const pending: Pending<number> = { key: "k-38", body: 38 }
  assert.equal(keyFor(pending, 38, counter()), "k-38")
  assert.equal(keyFor(pending, 39, counter()), "000102030405060708090a0b0c0d0e0f")
})

test("pendingAfter keeps the pending save only while the outcome is not known", () => {
  const pending = { key: "first", body: BODY }
  const problem = consoleProblem(NETWORK_PROBLEM_TYPE, "offline")
  assert.equal(pendingAfter({ kind: "failed", problem }, pending), pending)
  assert.equal(pendingAfter({ kind: "aborted" }, pending), pending)
  assert.equal(pendingAfter({ kind: "unknown", problem }, pending), pending)
  assert.equal(pendingAfter({ kind: "saved", revision: 42, stillStored: [] }, pending), null)
  assert.equal(pendingAfter({ kind: "refused", problem, replay: false }, pending), null)
  assert.equal(pendingAfter({ kind: "conflict", problem }, pending), null)
})
