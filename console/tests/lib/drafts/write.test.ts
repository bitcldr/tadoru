import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { Guard } from "../../../lib/api/settings.ts"
import { type SaveOptions, sendKeyed, type SentOutcome } from "../../../lib/drafts/save.ts"
import {
  keySettles,
  pendingFor,
  type PendingWrite,
  type WriteEvent,
  type WriteView,
  writeKey,
  writeView,
} from "../../../lib/drafts/write.ts"
import { serverTag } from "../../helpers.ts"

// The identity of an upload, as the page keeps it.
type Upload = { id: string; action: "block" | "allow"; accept: string | null; body: string }

const UPLOAD: Upload = { id: "ours", action: "block", accept: null, body: "ads.example.com\n" }
const ETAG = serverTag(41)
const FIRST = "first-key"
// The first key that counter() makes.
const NEW = "000102030405060708090a0b0c0d0e0f"

// Fills the bytes with 0, 1, 2, ..., so a new key is known.
function counter() {
  let next = 0
  return (bytes: Uint8Array): Uint8Array => {
    bytes.forEach((_, index) => (bytes[index] = (next + index) % 256))
    next += 1
    return bytes
  }
}

function failure(status: number, kind: string, extra: Partial<Problem> = {}): Result<unknown> {
  return { ok: false, problem: { type: `/problems/${kind}`, title: kind, status, ...extra } }
}

const NETWORK: Result<unknown> = { ok: false, problem: consoleProblem(NETWORK_PROBLEM_TYPE, "offline") }
const SAVED: Result<unknown> = { ok: true, data: { revision: 12, command: "c1" }, etag: undefined }

// Sends the write through sendKeyed with these answers, one for each try,
// and gives the outcome and the keys that each try sent. An answer can be a
// function of the guard of its try.
async function send(answers: (Result<unknown> | ((guard: Guard) => Result<unknown>))[], extra: SaveOptions = {}) {
  const keys: string[] = []
  const change = (guard: Guard): Promise<Result<unknown>> => {
    keys.push(guard.idempotencyKey)
    const answer = answers[keys.length - 1]
    if (answer === undefined) throw new Error(`no answer for try ${keys.length}`)
    return Promise.resolve(typeof answer === "function" ? answer(guard) : answer)
  }
  const options: SaveOptions = { wait: () => Promise.resolve(), deadline: () => new AbortController().signal, ...extra }
  const outcome = await sendKeyed(change, ETAG, FIRST, options)
  return { outcome, keys }
}

// The key of the next click on the same request, after this outcome.
function nextKey(outcome: SentOutcome<unknown>): string {
  const pending: PendingWrite<Upload> = { key: FIRST, request: UPLOAD }
  return writeKey(keySettles(outcome) ? null : pending, { ...UPLOAD }, counter())
}

const FORM: WriteView = { kind: "form" }
const REVIEW: WriteView = { kind: "review", afterForm: true }
const ALONE: WriteView = { kind: "review", afterForm: false }
const CLOSED: WriteView = { kind: "closed" }

const sent = (outcome: SentOutcome<unknown>): WriteEvent => ({ kind: "sent", outcome })
const PROBLEM: Problem = { type: "/problems/list-shared", title: "list-shared", status: 409 }
const OUTCOMES: Record<SentOutcome<unknown>["kind"], SentOutcome<unknown>> = {
  saved: { kind: "saved", answer: { revision: 12 } },
  refused: { kind: "refused", problem: PROBLEM, replay: false },
  conflict: { kind: "conflict", problem: PROBLEM },
  unknown: { kind: "unknown", problem: PROBLEM },
  failed: { kind: "failed", problem: PROBLEM },
  aborted: { kind: "aborted" },
}

test("writeView: review from the form gives the review after a form", () => {
  assert.deepEqual(writeView(FORM, { kind: "review" }), REVIEW)
})

test("writeView: a close that the drawer decided closes every view", () => {
  // A form with no change, the second click on "Discard changes", or the
  // back gesture of Android: the drawer has armed already where it could.
  for (const view of [FORM, REVIEW, ALONE, CLOSED]) assert.deepEqual(writeView(view, { kind: "close" }), CLOSED)
})

test("writeView: back and sent do nothing in the form", () => {
  assert.deepEqual(writeView(FORM, { kind: "back" }), FORM)
  assert.deepEqual(writeView(FORM, sent(OUTCOMES.saved)), FORM)
})

test("writeView: back of a review after a form goes back to the form", () => {
  // The review loses nothing that the user typed, so it never arms.
  assert.deepEqual(writeView(REVIEW, { kind: "back" }), FORM)
})

test("writeView: back of the review of a delete closes the drawer", () => {
  assert.deepEqual(writeView(ALONE, { kind: "back" }), CLOSED)
})

test("writeView: a 200 closes each review, and every other outcome keeps it", () => {
  for (const view of [REVIEW, ALONE]) {
    assert.deepEqual(writeView(view, sent(OUTCOMES.saved)), CLOSED)
    for (const kind of ["refused", "conflict", "unknown", "failed", "aborted"] as const) {
      assert.deepEqual(writeView(view, sent(OUTCOMES[kind])), view, `${kind} after a form: ${view.afterForm}`)
    }
    assert.deepEqual(writeView(view, { kind: "review" }), view)
  }
})

test("writeView: a closed drawer stays closed", () => {
  const events: WriteEvent[] = [{ kind: "review" }, { kind: "back" }, { kind: "close" }, sent(OUTCOMES.saved)]
  for (const event of events) assert.deepEqual(writeView(CLOSED, event), CLOSED)
})

test("the key stays after a 503 still-writing on each try", async () => {
  const still = failure(503, "still-writing")
  const { outcome, keys } = await send([still, still, still])
  assert.equal(outcome.kind, "unknown")
  assert.deepEqual(keys, [FIRST, FIRST, FIRST])
  assert.equal(nextKey(outcome), FIRST)
})

test("the key stays after a network problem on each try", async () => {
  const { outcome } = await send([NETWORK, NETWORK, NETWORK])
  assert.equal(outcome.kind, "unknown")
  assert.equal(nextKey(outcome), FIRST)
})

test("the key stays after the deadline of each try", async () => {
  // The client turns the abort of the deadline into the network problem.
  const late = (guard: Guard) => {
    assert.equal(guard.signal?.aborted, true)
    return NETWORK
  }
  const { outcome, keys } = await send([late, late, late], { deadline: () => AbortSignal.abort() })
  assert.equal(outcome.kind, "unknown")
  assert.equal(keys.length, 3)
  assert.equal(nextKey(outcome), FIRST)
})

test("the key stays after a 409 unfinished", async () => {
  const { outcome, keys } = await send([failure(409, "unfinished")])
  assert.equal(outcome.kind, "unknown")
  assert.equal(keys.length, 1)
  assert.equal(nextKey(outcome), FIRST)
})

test("the key stays after an abort of the page, because the write may have landed", async () => {
  const page = new AbortController()
  const { outcome } = await send(
    [
      () => {
        page.abort()
        return NETWORK
      },
    ],
    { signal: page.signal },
  )
  assert.equal(outcome.kind, "aborted")
  assert.equal(nextKey(outcome), FIRST)
})

test("a 200 settles the key, also on a resend", async () => {
  assert.equal(nextKey((await send([SAVED])).outcome), NEW)
  const resent = await send([failure(503, "still-writing"), SAVED])
  assert.equal(resent.outcome.kind, "saved")
  assert.equal(nextKey(resent.outcome), NEW)
})

test("any other refusal, such as a 404, a 413, a 503 or another 409, is failed and settles the key", async () => {
  for (const [status, kind] of [
    [409, "list-shared"],
    [409, "source-not-uploaded"],
    [404, "not-found"],
    [413, "too-large"],
    [503, "busy"],
  ] as const) {
    const { outcome } = await send([failure(status, kind)])
    assert.equal(outcome.kind, "failed", kind)
    assert.equal(nextKey(outcome), NEW, kind)
  }
})

test("a 422, a 409 already-refused and a 409 stale-revision settle the key", async () => {
  for (const [status, kind, outcomeKind] of [
    [422, "list-unusable", "refused"],
    [409, "already-refused", "refused"],
    [409, "stale-revision", "conflict"],
  ] as const) {
    const { outcome } = await send([failure(status, kind)])
    assert.equal(outcome.kind, outcomeKind, kind)
    assert.equal(nextKey(outcome), NEW, kind)
  }
})

test("writeKey keeps the key of the same request, in any order of its members", () => {
  const pending: PendingWrite<Upload> = { key: FIRST, request: UPLOAD }
  const same: Upload = { body: "ads.example.com\n", accept: null, action: "block", id: "ours" }
  assert.equal(writeKey(pending, same, counter()), FIRST)
})

test("writeKey gives a new key for a change of the id, the action, accept or the body", () => {
  const pending: PendingWrite<Upload> = { key: FIRST, request: UPLOAD }
  const changed: Upload[] = [
    { ...UPLOAD, id: "ours-2" },
    { ...UPLOAD, action: "allow" },
    { ...UPLOAD, accept: "sha256:0f1e" },
    { ...UPLOAD, body: "ads.example.com\ntracker.example.net\n" },
  ]
  for (const request of changed) assert.equal(writeKey(pending, request, counter()), NEW, JSON.stringify(request))
})

test("writeKey with no pending write makes a new key", () => {
  assert.equal(writeKey<Upload>(null, UPLOAD, counter()), NEW)
  assert.match(writeKey<Upload>(null, UPLOAD), /^[0-9a-f]{32}$/)
})

test("writeKey of a delete keeps the key of the same id", () => {
  const pending: PendingWrite<{ id: string }> = { key: FIRST, request: { id: "ours" } }
  assert.equal(writeKey(pending, { id: "ours" }, counter()), FIRST)
  assert.equal(writeKey(pending, { id: "theirs" }, counter()), NEW)
})

test("pendingFor covers the same request, in any order of its members", () => {
  const pending: PendingWrite<Upload> = { key: FIRST, request: UPLOAD }
  assert.equal(pendingFor(pending, { body: "ads.example.com\n", accept: null, action: "block", id: "ours" }), true)
  assert.equal(pendingFor<Upload>(null, UPLOAD), false)
})

test("pendingFor covers no other id", () => {
  const pending: PendingWrite<Upload> = { key: FIRST, request: UPLOAD }
  assert.equal(pendingFor(pending, { ...UPLOAD, id: "theirs" }), false)
  assert.equal(pendingFor(pending, { ...UPLOAD, id: "Ours" }), false)
})

test("pendingFor covers no request of the same id that gets a new key", () => {
  // After an unknown outcome and "Read again", another file or action for
  // the same name would replace the list, so the check of a taken name runs.
  const pending: PendingWrite<Upload> = { key: FIRST, request: UPLOAD }
  const changed: Upload[] = [
    { ...UPLOAD, body: "tracker.example.net\n" },
    { ...UPLOAD, action: "allow" },
    { ...UPLOAD, accept: "sha256:0f1e" },
  ]
  for (const request of changed) {
    assert.equal(pendingFor(pending, request), false, JSON.stringify(request))
    assert.notEqual(writeKey(pending, request, counter()), FIRST)
  }
})
