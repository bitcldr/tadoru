import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE } from "../../../lib/api/problem.ts"
import type { Applied, Guard, SettingsBody } from "../../../lib/api/settings.ts"
import { type Draft, newDraft } from "../../../lib/settings/draft.ts"
import { keyFor, newKey, pendingAfter } from "../../../lib/settings/key.ts"
import { saveSettings } from "../../../lib/settings/save.ts"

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
  const draft = newDraft({ max_retries: 2 }, '"41"')
  assert.equal(keyFor(draft, BODY, counter()), "000102030405060708090a0b0c0d0e0f")
})

test("keyFor with a pending of the same body keeps its key", () => {
  const draft: Draft = { ...newDraft({}, '"41"'), pending: { key: "first", body: BODY } }
  assert.equal(keyFor(draft, { max_retries: 4, forwarders: ["1.1.1.1"] }, counter()), "first")
  assert.equal(keyFor(draft, { forwarders: ["1.1.1.1"], max_retries: 4 }, counter()), "first")
})

test("keyFor with a pending of another body makes a new key", () => {
  const draft: Draft = { ...newDraft({}, '"41"'), pending: { key: "first", body: BODY } }
  const random = counter()
  assert.notEqual(keyFor(draft, { max_retries: 5, forwarders: ["1.1.1.1"] }, random), "first")
  assert.notEqual(keyFor(draft, { max_retries: 4 }, random), "first")
  assert.notEqual(keyFor(draft, { ...BODY, cache_bytes: 1024 }, random), "first")
})

const NETWORK: Result<Applied> = { ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, "offline") }
const SAVED: Result<Applied> = { ok: true, data: { revision: 42, command: "c1" }, etag: undefined }
const REFUSED: Result<Applied> = {
  ok: false,
  problem: { type: "/problems/invalid-configuration", title: "Invalid", status: 422, setting: "max_retries" },
}
const CONFLICT: Result<Applied> = {
  ok: false,
  problem: { type: "/problems/stale-revision", title: "Stale", status: 409, current_revision: 43 },
}

// Runs two saves of the same body as the form does: the key of keyFor, the
// pending save before the first try, and pendingAfter on the outcome. It
// gives the keys that the server got.
async function twoSaves(first: Result<Applied>[]): Promise<string[]> {
  const keys: string[] = []
  const answers = [...first, SAVED]
  const change = (_body: SettingsBody, guard: Guard): Promise<Result<Applied>> => {
    keys.push(guard.idempotencyKey)
    const answer = answers.shift()
    if (answer === undefined) throw new Error("no answer")
    return Promise.resolve(answer)
  }
  const random = counter()
  const options = { wait: () => Promise.resolve(), deadline: () => new AbortController().signal }
  let draft: Draft = { ...newDraft({ max_retries: 2 }, '"41"'), edits: { max_retries: "4" } }
  for (let save = 0; save < 2; save += 1) {
    const key = keyFor(draft, BODY, random)
    draft = { ...draft, pending: { key, body: BODY } }
    const outcome = await saveSettings(change, BODY, '"41"', key, options)
    draft = { ...draft, pending: pendingAfter(outcome, draft.pending) }
  }
  return keys
}

test("after unknown, a second save of the same body sends the first key", async () => {
  const keys = await twoSaves([NETWORK, NETWORK, NETWORK])
  assert.equal(keys.length, 4)
  assert.ok(keys.every((key) => key === keys[0]))
})

for (const [name, answer] of [
  ["saved", SAVED],
  ["refused", REFUSED],
  ["conflict", CONFLICT],
] as const) {
  test(`after ${name}, a second save sends a new key`, async () => {
    const keys = await twoSaves([answer])
    assert.equal(keys.length, 2)
    assert.notEqual(keys[1], keys[0])
  })
}

test("pendingAfter keeps the pending save after failed and aborted", () => {
  const pending = { key: "first", body: BODY }
  const problem = consoleProblem(NETWORK_PROBLEM_TYPE, "offline")
  assert.equal(pendingAfter({ kind: "failed", problem }, pending), pending)
  assert.equal(pendingAfter({ kind: "aborted" }, pending), pending)
  assert.equal(pendingAfter({ kind: "unknown", problem }, pending), pending)
  assert.equal(pendingAfter({ kind: "saved", revision: 42, stillStored: [] }, pending), null)
})
