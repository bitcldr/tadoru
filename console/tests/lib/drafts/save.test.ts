import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { Applied, Guard, KeyGuard, SettingsBody } from "../../../lib/api/settings.ts"
import { type SaveOptions, sendGuarded, sendKeyed } from "../../../lib/drafts/save.ts"
import { serverTag } from "../../helpers.ts"

const BODY: SettingsBody = { max_retries: 4, "zones.retry": 600 }
const ETAG = serverTag(41)
const KEY = "0123456789abcdef0123456789abcdef"

type Try = { body: SettingsBody; guard: Guard }

// A change function that gives each answer in turn and records each try.
// An answer can be a function, which runs during the try, with its guard.
type Answer = Result<Applied> | ((guard: Guard) => Result<Applied>)

function changes(...answers: Answer[]) {
  const tries: Try[] = []
  const change = (body: SettingsBody, guard: Guard): Promise<Result<Applied>> => {
    tries.push({ body, guard })
    const answer = answers[tries.length - 1]
    if (answer === undefined) throw new Error(`no answer for try ${tries.length}`)
    return Promise.resolve(typeof answer === "function" ? answer(guard) : answer)
  }
  return { change, tries }
}

// The wait records each delay and returns at once, so no test waits.
function options(extra: Partial<SaveOptions> = {}) {
  const waits: number[] = []
  const deadlines: number[] = []
  const wait = (ms: number): Promise<void> => {
    waits.push(ms)
    return Promise.resolve()
  }
  const deadline = (ms: number): AbortSignal => {
    deadlines.push(ms)
    return new AbortController().signal
  }
  return { waits, deadlines, options: { wait, deadline, ...extra } }
}

// A 200 of the save. The server adds `warnings`, empty here.
function ok(applied: Omit<Applied, "warnings">): Result<Applied> {
  return { ok: true, data: { ...applied, warnings: [] }, etag: undefined }
}

function problem(status: number, kind: string, extra: Partial<Problem> = {}): Result<Applied> {
  return { ok: false, problem: { type: `/problems/${kind}`, title: kind, status, ...extra } }
}

const NETWORK: Result<Applied> = {
  ok: false,
  problem: consoleProblem(NETWORK_PROBLEM_TYPE, "The operation was aborted"),
}
const STILL_WRITING = problem(503, "still-writing", { detail: "The change is still being written" })
const STILL_STORED = [{ column: "name", rows: 4120, clear_with: "DELETE /api/queries" } as const]

test("a 200 gives saved after one try, with the revision and still_stored", async () => {
  const { change, tries } = changes(ok({ revision: 42, command: "c1", still_stored: STILL_STORED }))
  const { waits, deadlines, options: opts } = options()
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, opts)
  assert.deepEqual(outcome, { kind: "saved", revision: 42, stillStored: STILL_STORED })
  assert.equal(tries.length, 1)
  assert.deepEqual(tries[0]?.body, BODY)
  assert.equal(tries[0]?.guard.ifMatch, ETAG)
  assert.equal(tries[0]?.guard.idempotencyKey, KEY)
  assert.deepEqual(waits, [])
  assert.deepEqual(deadlines, [25_000])
})

test("a 200 with waits_for_restart gives saved with waits, and an empty list gives none", async () => {
  const waiting = changes(ok({ revision: 42, command: "c1", waits_for_restart: ["udp_workers"] }))
  const outcome = await sendGuarded((guard) => waiting.change(BODY, guard), ETAG, KEY, options().options)
  assert.deepEqual(outcome, { kind: "saved", revision: 42, stillStored: [], waits: ["udp_workers"] })
  const empty = changes(ok({ revision: 42, command: "c1", waits_for_restart: [] }))
  const none = await sendGuarded((guard) => empty.change(BODY, guard), ETAG, KEY, options().options)
  assert.deepEqual(none, { kind: "saved", revision: 42, stillStored: [] })
})

test("a 503 still-writing, then a 200, gives saved after two tries with the same key and body", async () => {
  const { change, tries } = changes(STILL_WRITING, ok({ revision: 42, command: "c1" }))
  const { waits, options: opts } = options()
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, opts)
  assert.deepEqual(outcome, { kind: "saved", revision: 42, stillStored: [] })
  assert.equal(tries.length, 2)
  assert.equal(tries[1]?.body, tries[0]?.body)
  assert.equal(tries[1]?.guard.idempotencyKey, KEY)
  assert.equal(tries[1]?.guard.ifMatch, ETAG)
  assert.deepEqual(waits, [2_000])
})

test("three unknown outcomes give unknown, with the problem of the last try", async () => {
  const { change, tries } = changes(STILL_WRITING, NETWORK, STILL_WRITING)
  const { waits, options: opts } = options()
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, opts)
  assert.equal(outcome.kind, "unknown")
  assert.equal(outcome.kind === "unknown" && outcome.problem.type, "/problems/still-writing")
  assert.equal(tries.length, 3)
  assert.ok(tries.every((one) => one.guard.idempotencyKey === KEY))
  assert.deepEqual(waits, [2_000, 2_000])
})

test("a network problem on each try gives unknown after two resends", async () => {
  const { change, tries } = changes(NETWORK, NETWORK, NETWORK)
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options().options)
  assert.equal(outcome.kind, "unknown")
  assert.equal(outcome.kind === "unknown" && outcome.problem.type, NETWORK_PROBLEM_TYPE)
  assert.equal(tries.length, 3)
})

test("a deadline abort during a try gives a resend", async () => {
  const deadlines: AbortController[] = []
  const deadline = (): AbortSignal => {
    const controller = new AbortController()
    deadlines.push(controller)
    return controller.signal
  }
  const page = new AbortController()
  const timedOut = (guard: Guard): Result<Applied> => {
    deadlines.at(-1)?.abort()
    assert.equal(guard.signal?.aborted, true)
    return NETWORK
  }
  const { change, tries } = changes(timedOut, ok({ revision: 42, command: "c1" }))
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, {
    ...options().options,
    deadline,
    signal: page.signal,
  })
  assert.equal(outcome.kind, "saved")
  assert.equal(tries.length, 2)
  assert.equal(tries[1]?.guard.signal?.aborted, false)
})

test("a page abort during a try gives aborted with no resend", async () => {
  const page = new AbortController()
  const closed = (guard: Guard): Result<Applied> => {
    page.abort()
    assert.equal(guard.signal?.aborted, true)
    return NETWORK
  }
  const { change, tries } = changes(closed, ok({ revision: 42, command: "c1" }))
  const { waits, options: opts } = options({ signal: page.signal })
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, opts)
  assert.deepEqual(outcome, { kind: "aborted" })
  assert.equal(tries.length, 1)
  assert.deepEqual(waits, [])
})

test("a page abort during the wait gives aborted with no resend", async () => {
  const page = new AbortController()
  const { change, tries } = changes(STILL_WRITING, ok({ revision: 42, command: "c1" }))
  const wait = (): Promise<void> => {
    page.abort()
    return Promise.resolve()
  }
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, {
    ...options().options,
    wait,
    signal: page.signal,
  })
  assert.deepEqual(outcome, { kind: "aborted" })
  assert.equal(tries.length, 1)
})

test("a 422 gives refused, not a replay", async () => {
  const refusal = problem(422, "invalid-configuration", { setting: "forwarders[2]", detail: "not an address" })
  const { change, tries } = changes(refusal)
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options().options)
  assert.equal(outcome.kind, "refused")
  if (outcome.kind !== "refused") return
  assert.equal(outcome.replay, false)
  assert.equal(outcome.problem.setting, "forwarders[2]")
  assert.equal(outcome.problem.detail, "not an address")
  assert.equal(tries.length, 1)
})

test("a 409 stale-revision gives conflict", async () => {
  const { change, tries } = changes(problem(409, "stale-revision", { current_revision: 43 }))
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options().options)
  assert.equal(outcome.kind, "conflict")
  assert.equal(outcome.kind === "conflict" && outcome.problem.current_revision, 43)
  assert.equal(tries.length, 1)
})

for (const kind of ["stopping", "too-many-changes"]) {
  test(`a 503 ${kind} gives failed with no resend`, async () => {
    const { change, tries } = changes(problem(503, kind))
    const { waits, options: opts } = options()
    const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, opts)
    assert.equal(outcome.kind, "failed")
    assert.equal(outcome.kind === "failed" && outcome.problem.type, `/problems/${kind}`)
    assert.equal(tries.length, 1)
    assert.deepEqual(waits, [])
  })
}

test("another 409 type and a 400 give failed", async () => {
  for (const answer of [problem(409, "not-a-revision"), problem(400, "bad-request")]) {
    const { change, tries } = changes(answer)
    const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options().options)
    assert.equal(outcome.kind, "failed")
    assert.equal(tries.length, 1)
  }
})

test("a 409 already-refused replay gives a refused replay with the detail of the server", async () => {
  const replay = problem(409, "already-refused", {
    detail: "max_retries: must be at most 10",
    setting: "max_retries",
  })
  const { change, tries } = changes(STILL_WRITING, replay)
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options().options)
  assert.equal(outcome.kind, "refused")
  if (outcome.kind !== "refused") return
  assert.equal(outcome.replay, true)
  assert.equal(outcome.problem.detail, "max_retries: must be at most 10")
  assert.equal(tries.length, 2)
})

test("a 409 unfinished replay gives unknown with no more resends", async () => {
  const { change, tries } = changes(STILL_WRITING, problem(409, "unfinished"), ok({ revision: 42, command: "c1" }))
  const { waits, options: opts } = options()
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, opts)
  assert.equal(outcome.kind, "unknown")
  assert.equal(outcome.kind === "unknown" && outcome.problem.type, "/problems/unfinished")
  assert.equal(tries.length, 2)
  assert.deepEqual(waits, [2_000])
})

test("a page that closed before the first try gives aborted and sends nothing", async () => {
  const page = new AbortController()
  page.abort()
  const { change, tries } = changes(ok({ revision: 42, command: "c1" }))
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options({ signal: page.signal }).options)
  assert.deepEqual(outcome, { kind: "aborted" })
  assert.equal(tries.length, 0)
})

// Lets the promises that wait run, while the timers stay mocked.
function settle(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve))
}

test("the default wait sends again after 2 seconds", async (context) => {
  context.mock.timers.enable({ apis: ["setTimeout"] })
  const { change, tries } = changes(NETWORK, ok({ revision: 42, command: "c1" }))
  const saving = sendGuarded((guard) => change(BODY, guard), ETAG, KEY)
  await settle()
  assert.equal(tries.length, 1)
  context.mock.timers.tick(1_999)
  await settle()
  assert.equal(tries.length, 1)
  context.mock.timers.tick(1)
  assert.equal((await saving).kind, "saved")
  assert.equal(tries.length, 2)
})

test("a page abort ends the default wait at once, with no resend", async (context) => {
  context.mock.timers.enable({ apis: ["setTimeout"] })
  const page = new AbortController()
  const { change, tries } = changes(NETWORK, ok({ revision: 42, command: "c1" }))
  const saving = sendGuarded((guard) => change(BODY, guard), ETAG, KEY, { signal: page.signal })
  await settle()
  page.abort()
  assert.deepEqual(await saving, { kind: "aborted" })
  assert.equal(tries.length, 1)
})

test("a 200 replay with an empty still_stored gives saved with no entries", async () => {
  const { change } = changes(NETWORK, ok({ revision: 42, command: "c1", still_stored: [] }))
  const outcome = await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, options().options)
  assert.deepEqual(outcome, { kind: "saved", revision: 42, stillStored: [] })
})

test("with no page signal, each try still has the deadline", async () => {
  const controller = new AbortController()
  const { change, tries } = changes(ok({ revision: 42, command: "c1" }))
  await sendGuarded((guard) => change(BODY, guard), ETAG, KEY, {
    wait: () => Promise.resolve(),
    deadline: () => controller.signal,
  })
  controller.abort()
  assert.equal(tries[0]?.guard.signal?.aborted, true)
})

test("sendKeyed gives the answer of the server, and sends no If-Match without an etag", async () => {
  const frozen = { zone: "home-arpa", serial: 7, since: 1_792_317_600 }
  const tries: KeyGuard[] = []
  const change = (guard: KeyGuard): Promise<Result<typeof frozen>> => {
    tries.push(guard)
    return Promise.resolve({ ok: true, data: frozen, etag: undefined })
  }
  const outcome = await sendKeyed(change, undefined, KEY, options().options)
  assert.deepEqual(outcome, { kind: "saved", answer: frozen })
  assert.equal(tries.length, 1)
  assert.equal("ifMatch" in (tries[0] ?? {}), false)
  assert.equal(tries[0]?.idempotencyKey, KEY)
})

test("sendKeyed sends If-Match when it gets an etag, and resends after a 503 still-writing", async () => {
  const { change, tries } = changes(STILL_WRITING, ok({ revision: 42, command: "c1" }))
  const { waits, options: opts } = options()
  const outcome = await sendKeyed((guard) => change(BODY, guard), ETAG, KEY, opts)
  assert.deepEqual(outcome, { kind: "saved", answer: { revision: 42, command: "c1", warnings: [] } })
  assert.equal(tries.length, 2)
  assert.ok(tries.every((one) => one.guard.ifMatch === ETAG && one.guard.idempotencyKey === KEY))
  assert.deepEqual(waits, [2_000])
})

test("after a try with no answer, an answer that says nothing of the change leaves it unknown", async () => {
  const answers = [problem(401, "no-session"), problem(403, "forbidden"), problem(408, "slow-body")]
  for (const answer of [...answers, problem(429, "quota"), problem(500, "internal"), problem(503, "not-ready")]) {
    const { change, tries } = changes(NETWORK, answer)
    const outcome = await sendKeyed((guard) => change(BODY, guard), ETAG, KEY, options().options)
    assert.equal(outcome.kind, "unknown", JSON.stringify(answer))
    assert.equal(tries.length, 2)
  }
})

test("the same answer to the first try settles it, and a refusal settles an unknown one", async () => {
  const first = changes(problem(429, "quota"))
  assert.equal((await sendKeyed((guard) => first.change(BODY, guard), ETAG, KEY, options().options)).kind, "failed")
  for (const [answer, kind] of [
    [problem(404, "not-found"), "failed"],
    [problem(409, "key-reused"), "failed"],
    [problem(409, "stale-revision"), "conflict"],
    [problem(422, "invalid"), "refused"],
  ] as const) {
    const { change } = changes(NETWORK, answer)
    assert.equal((await sendKeyed((guard) => change(BODY, guard), ETAG, KEY, options().options)).kind, kind)
  }
})
