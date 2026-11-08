import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { Applied, Guard, SettingsBody } from "../../../lib/api/settings.ts"
import type { Conflict } from "../../../lib/drafts/conflicts.ts"
import { changesOf, type Draft, editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import { afterRead, canSave } from "../../../lib/drafts/form.ts"
import { afterSave, type FormState, restartNotices, saveRequest, type Settled } from "../../../lib/drafts/outcome.ts"
import { rulesOf } from "../../../lib/drafts/rules.ts"
import { sendGuarded } from "../../../lib/drafts/save.ts"
import { readFixture, serverTag } from "../../helpers.ts"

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

const BASE = { max_retries: 2, forwarders: ["1.1.1.1"], resolution: "forward" }
const NETWORK = consoleProblem(NETWORK_PROBLEM_TYPE, "offline")
const PROBLEM: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }

function edited(edits: Record<string, string>): Draft {
  let draft = newDraft(BASE, serverTag(41))
  for (const [key, input] of Object.entries(edits)) draft = editDraft(draft, key, input)
  return draft
}

function state(draft: Draft, extra: Partial<FormState> = {}): FormState {
  return { draft, conflicts: [], unknown: false, ...extra }
}

test("saveRequest sends only the changes, with the ETag and a new key", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [], counter())
  assert.ok(request)
  assert.deepEqual(request.pending, { key: "000102030405060708090a0b0c0d0e0f", body: { max_retries: 4 } })
  assert.equal(request.etag, serverTag(41))
  assert.equal(request.draft.pending, request.pending)
})

test("saveRequest refuses a draft that cannot save", () => {
  assert.equal(saveRequest(null, []), null)
  assert.equal(saveRequest(newDraft(BASE, serverTag(41)), []), null)
  assert.equal(saveRequest({ ...edited({ max_retries: "4" }), etag: undefined }, []), null)
  assert.equal(saveRequest(edited({ max_retries: "4a" }), []), null)
})

test("saveRequest waits while a conflict waits for a pick", () => {
  const draft = edited({ max_retries: "4" })
  const open: Conflict = { key: "max_retries", mine: "4", revision: 43, pick: null }
  assert.equal(saveRequest(draft, [open]), null)
  assert.ok(saveRequest(draft, [{ ...open, pick: "mine" }]))
})

test("saveRequest keeps the key of the pending save while the body stays", () => {
  const draft = { ...edited({ max_retries: "4" }), pending: { key: "first", body: { max_retries: 4 } } }
  assert.equal(saveRequest(draft, [], counter())?.pending.key, "first")
  const other = editDraft(draft, "max_retries", "5")
  assert.notEqual(saveRequest(other, [], counter())?.pending.key, "first")
})

test("afterSave of saved shows the saved values and the new revision, with no tag, until the read again", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [], counter())
  assert.ok(request)
  const picked: Conflict = { key: "max_retries", mine: "4", revision: 43, pick: "mine" }
  const stored = { column: "name", rows: 7, clear_with: "DELETE /api/queries" } as const
  const after = afterSave("server", state(request.draft, { conflicts: [picked], unknown: true }), request.pending, {
    kind: "saved",
    revision: 42,
    stillStored: [stored],
  })
  assert.deepEqual(after.draft, { ...newDraft({ ...BASE, max_retries: 4 }, undefined), revision: 42 })
  assert.equal(after.draft.etag, undefined)
  assert.deepEqual(after.conflicts, [])
  assert.equal(after.unknown, false)
  assert.equal(after.refusal, null)
  assert.deepEqual(after.notices, [
    { kind: "saved", phrase: { key: "settings.savedAs", values: { revision: 42 } }, revision: 42 },
    { kind: "info", phrase: { key: "settings.stillStored.name", values: { count: 7 } } },
  ])
})

test("afterSave of saved keeps an edit that the user made during the save", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const during = editDraft(request.draft, "resolution", "recurse")
  const after = afterSave("server", state(during), request.pending, { kind: "saved", revision: 42, stillStored: [] })
  assert.deepEqual(after.draft.edits, { resolution: "recurse" })
  assert.equal(after.draft.base.max_retries, 4)
  assert.equal(after.draft.pending, null)
})

test("after saved, the form cannot save until the read again gives the tag of the new revision", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const during = editDraft(request.draft, "resolution", "recurse")
  const after = afterSave("server", state(during), request.pending, { kind: "saved", revision: 42, stillStored: [] })
  // An edit made during the save waits: no tag of a read, so no save and no
  // If-Match built from the revision of Applied (ADR-029).
  assert.equal(canSave(after.draft, changesOf(after.draft)), false)
  assert.equal(saveRequest(after.draft, []), null)
  // The read again of the saved revision gives its tag, keeps the edit, and
  // shows no toast of a merge.
  const read = afterRead(after.draft, { ...BASE, max_retries: 4 }, serverTag(42))
  assert.equal(read.draft.etag, serverTag(42))
  assert.equal(read.draft.revision, 42)
  assert.deepEqual(read.draft.edits, { resolution: "recurse" })
  assert.deepEqual(read.notices, [])
  assert.equal(saveRequest(read.draft, [])?.etag, serverTag(42))
})

test("after saved, a read again of a newer revision than the save gives the toast of the merge", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const during = editDraft(request.draft, "resolution", "recurse")
  const after = afterSave("server", state(during), request.pending, { kind: "saved", revision: 42, stillStored: [] })
  const read = afterRead(after.draft, { ...BASE, max_retries: 4 }, serverTag(43))
  assert.equal(read.draft.revision, 43)
  assert.equal(read.notices.length, 1)
})

test("afterSave of refused names a field of the form, and clears the key", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const problem = { ...PROBLEM, setting: "max_retries" }
  const after = afterSave("server", state(request.draft, { unknown: true }), request.pending, {
    kind: "refused",
    problem,
    replay: false,
  })
  assert.deepEqual(after.refusal, { field: "max_retries", problem })
  assert.equal(after.draft.pending, null)
  assert.deepEqual(after.draft.edits, { max_retries: "4" })
  assert.equal(after.unknown, false)
  assert.deepEqual(after.notices, [])
})

test("afterSave of refused shows a setting of the other file above the form", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  // A check across both files refuses a save of node.toml.
  const problem = { ...PROBLEM, setting: "forwarders[0]", file: "server.toml" }
  const after = afterSave("node", state(request.draft), request.pending, { kind: "refused", problem, replay: false })
  assert.deepEqual(after.refusal, { field: null, problem })
})

test("afterSave of a refused replay shows above the form, also with a setting", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const problem = { ...PROBLEM, status: 409, type: "/problems/already-refused", setting: "max_retries" }
  const after = afterSave("server", state(request.draft), request.pending, { kind: "refused", problem, replay: true })
  assert.equal(after.refusal?.field, null)
})

test("afterSave of conflict keeps the edits, clears the key and reads again", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const after = afterSave("server", state(request.draft, { unknown: true }), request.pending, {
    kind: "conflict",
    problem: { ...PROBLEM, status: 409, type: "/problems/stale-revision" },
  })
  assert.equal(after.unknown, false)
  assert.equal(after.draft.pending, null)
  assert.deepEqual(after.draft.edits, { max_retries: "4" })
  assert.deepEqual(after.notices, [])
})

test("afterSave of unknown keeps the key, says so, and gives a failed toast", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const after = afterSave("server", state(request.draft), request.pending, { kind: "unknown", problem: NETWORK })
  assert.equal(after.unknown, true)
  assert.equal(after.draft.pending, request.pending)
  assert.deepEqual(after.notices, [{ kind: "failed", problem: NETWORK }])
})

test("afterSave of failed keeps the key and the line of an earlier save with no answer", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const outcome: Settled = { kind: "failed", problem: { ...PROBLEM, status: 503, type: "/problems/stopping" } }
  for (const unknown of [true, false]) {
    const after = afterSave("server", state(request.draft, { unknown }), request.pending, outcome)
    assert.equal(after.unknown, unknown)
    assert.equal(after.draft.pending, request.pending)
    assert.deepEqual(after.notices, [{ kind: "failed", problem: outcome.problem }])
  }
})

const SAVED: Result<Applied> = { ok: true, data: { revision: 42, command: "c1" }, etag: undefined }
const NO_ANSWER: Result<Applied> = { ok: false, problem: NETWORK }
const REFUSED: Result<Applied> = { ok: false, problem: { ...PROBLEM, setting: "max_retries" } }
const CONFLICT: Result<Applied> = {
  ok: false,
  problem: { type: "/problems/stale-revision", title: "Stale", status: 409, current_revision: 43 },
}

// Runs two saves of the same edit as the hook does: saveRequest, the save
// sequence, then afterSave. It gives the keys that the server got.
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
  let form = state(edited({ max_retries: "4" }))
  for (let save = 0; save < 2; save += 1) {
    const request = saveRequest(form.draft, form.conflicts, random)
    if (request === null) throw new Error("no save")
    const body = request.pending.body
    const outcome = await sendGuarded((guard) => change(body, guard), request.etag, request.pending.key, options)
    if (outcome.kind === "aborted") throw new Error("aborted")
    // A save after saved needs an edit again, as after the read.
    const after = afterSave("server", { ...form, draft: request.draft }, request.pending, outcome)
    form = { ...after, draft: outcome.kind === "saved" ? edited({ max_retries: "4" }) : after.draft }
  }
  return keys
}

test("after unknown, a second save of the same body sends the first key", async () => {
  const keys = await twoSaves([NO_ANSWER, NO_ANSWER, NO_ANSWER])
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

test("afterSave of saved adds one toast when settings wait for a restart", () => {
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  const after = afterSave("server", state(request.draft), request.pending, {
    kind: "saved",
    revision: 42,
    stillStored: [],
    waits: ["udp_workers", "metrics_listen"],
  })
  assert.deepEqual(after.notices.at(-1), {
    kind: "info",
    phrase: { key: "settings.waitsRestart", values: { count: 2 } },
  })
})

test("restartNotices gives nothing with no setting that waits", () => {
  assert.deepEqual(restartNotices(undefined), [])
  assert.deepEqual(restartNotices([]), [])
})

test("afterSave of a null takes the default of the rules into base, so the read again finds no conflict", () => {
  const rules = rulesOf(readFixture(), "server")
  const draft = editDraft(newDraft({ ...BASE, max_retries: 4 }, serverTag(41)), "max_retries", null)
  const request = saveRequest(draft, [])
  assert.ok(request)
  assert.deepEqual(request.pending.body, { max_retries: null })
  // The user types 5 in the same field while the save runs.
  const during = editDraft(request.draft, "max_retries", "5")
  const after = afterSave(
    "server",
    state(during),
    request.pending,
    { kind: "saved", revision: 42, stillStored: [] },
    rules,
  )
  assert.equal(after.draft.base.max_retries, 2)
  const read = afterRead(after.draft, { ...BASE, max_retries: 2 }, serverTag(42))
  assert.deepEqual(read.conflicts, [])
  assert.deepEqual(read.draft.edits, { max_retries: "5" })
})

// "Use the default" puts null in the draft. After the save, the base takes the
// default, and the null that the body sent is no change any more.
test("afterSave of a saved null leaves no change: minimum_ttl of the DNS page", () => {
  const rules = rulesOf(readFixture(), "server")
  const draft = editDraft(newDraft({ ...BASE, minimum_ttl: 53 }, serverTag(41)), "minimum_ttl", null)
  const request = saveRequest(draft, [])
  assert.ok(request)
  assert.deepEqual(request.pending.body, { minimum_ttl: null })
  const after = afterSave(
    "server",
    state(request.draft),
    request.pending,
    { kind: "saved", revision: 42, stillStored: [] },
    rules,
  )
  assert.deepEqual(after.draft.edits, {})
  assert.deepEqual(changesOf(after.draft, rules).changes, [])
})

test("afterSave of a saved null leaves no change: the mode and the addresses of blocking.toml", () => {
  const rules = rulesOf(readFixture(), "blocking")
  let draft = newDraft({ mode: "address", block_v4: "192.0.2.10", block_v6: "2001:db8::10" }, serverTag(41))
  for (const key of ["mode", "block_v4", "block_v6"]) draft = editDraft(draft, key, null)
  const request = saveRequest(draft, [])
  assert.ok(request)
  assert.deepEqual(request.pending.body, { mode: null, block_v4: null, block_v6: null })
  const after = afterSave(
    "blocking",
    state(request.draft),
    request.pending,
    { kind: "saved", revision: 42, stillStored: [] },
    rules,
  )
  assert.deepEqual(after.draft.edits, {})
  assert.deepEqual(changesOf(after.draft, rules).changes, [])
})

test("afterSave keeps a null picked during the save of another value", () => {
  const rules = rulesOf(readFixture(), "server")
  const request = saveRequest(edited({ max_retries: "4" }), [])
  assert.ok(request)
  assert.deepEqual(request.pending.body, { max_retries: 4 })
  // The user picks "Use the default" while the save runs.
  const during = editDraft(request.draft, "max_retries", null)
  const after = afterSave(
    "server",
    state(during),
    request.pending,
    { kind: "saved", revision: 42, stillStored: [] },
    rules,
  )
  assert.deepEqual(after.draft.edits, { max_retries: null })
  const changes = changesOf(after.draft, rules).changes
  assert.equal(changes.length, 1)
  assert.equal(changes[0]?.old, 4)
  assert.equal(changes[0]?.new, null)
})

// docs/07-parity/01-new-settings.md, "The access list": an edit of the
// layout of the rows alone, which editDraft keeps while the user types, goes
// with the save, because the saved value is the value that it gives
// (CA-A-001).
const ACCESS_BASE = { allow_recursion: ["10.0.0.0/8"] }

function savedAccess(input: string) {
  const draft = editDraft(newDraft(ACCESS_BASE, serverTag(41)), "allow_recursion", input)
  const request = saveRequest(draft, [])
  assert.ok(request)
  return afterSave("node", state(request.draft), request.pending, { kind: "saved", revision: 42, stillStored: [] })
}

test("afterSave of saved drops a deny row with a space after it, which the save sent trimmed", () => {
  const after = savedAccess('[{"deny":false,"entry":"10.0.0.0/8"},{"deny":true,"entry":"10.1.0.0/16 "}]')
  assert.deepEqual(after.draft.base.allow_recursion, ["10.0.0.0/8", "!10.1.0.0/16"])
  assert.deepEqual(after.draft.edits, {})
  assert.deepEqual(after.conflicts, [])
  assert.equal(after.draft.pending, null)
})

test("afterSave of saved drops an empty row that the save did not send", () => {
  const after = savedAccess('[{"deny":true,"entry":"10.0.0.0/8"},{"deny":false,"entry":""}]')
  assert.deepEqual(after.draft.base.allow_recursion, ["!10.0.0.0/8"])
  assert.deepEqual(after.draft.edits, {})
  assert.deepEqual(after.conflicts, [])
})

// Decision 395: the save drops an edit of the layout alone only for the
// settings of its body. A new empty row of a list that the save did not send
// stays on the screen.
test("afterSave of saved keeps an empty row of a list that the body did not send", () => {
  let draft = newDraft({ ...ACCESS_BASE, name: "dns1" }, serverTag(41))
  const rows = '[{"deny":false,"entry":"10.0.0.0/8"},{"deny":false,"entry":""}]'
  draft = editDraft(draft, "allow_recursion", rows)
  draft = editDraft(draft, "name", "dns2")
  const request = saveRequest(draft, [])
  assert.ok(request)
  assert.deepEqual(request.pending.body, { name: "dns2" })
  const after = afterSave("node", state(request.draft), request.pending, {
    kind: "saved",
    revision: 42,
    stillStored: [],
  })
  assert.deepEqual(after.draft.edits, { allow_recursion: rows })
  assert.deepEqual(after.conflicts, [])
})

// The null that turned the switch enabled on is saved as its default, on, so
// the form shows on and holds no edit until the read again.
test("afterSave of the switch enabled turned on shows on, with no edit left", () => {
  const draft = editDraft(newDraft({ enabled: false }, serverTag(41)), "enabled", true)
  const request = saveRequest(draft, [])
  assert.ok(request)
  assert.deepEqual(request.pending.body, { enabled: null })
  const after = afterSave(
    "blocking",
    state(request.draft),
    request.pending,
    { kind: "saved", revision: 42, stillStored: [] },
    rulesOf(readFixture(), "blocking"),
  )
  assert.equal(after.draft.base.enabled, true)
  assert.deepEqual(after.draft.edits, {})
})
