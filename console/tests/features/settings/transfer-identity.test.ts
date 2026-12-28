// The rules of the row "Transfer identity" of This node: what it shows by role and by the read, the
// read that takes a 404 absent for a state, what each answer of a make or a replace does, the doubt
// that an open answer leaves until a new read, the question of a replace that reads first, and the
// link of ?setting= that opens the row.
import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryClient } from "@tanstack/query-core"

import { settingStep } from "../../../features/settings/find.ts"
import {
  actionsHeld,
  askQuestion,
  DOUBT_BOUND_MS,
  doubtBound,
  doubtState,
  doubtWords,
  identityChange,
  identityMark,
  identityOutcome,
  identityQuery,
  identityRead,
  identityReads,
  identityRow,
  nextQuestion,
  questionAsk,
  readsIdentity,
  replaceQuestion,
} from "../../../features/settings/transfer-identity.ts"
import type { Result } from "../../../lib/api/client.ts"
import { keys } from "../../../lib/api/keys.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { TransferIdentityMade } from "../../../lib/api/transfer-identity.ts"
import { json, problem, sessionOf, stubFetch } from "../../helpers.ts"

const IDENTITY = {
  certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
  certificate_sha256: "3F:9A:C1",
  not_after: 2_111_360_000,
  not_before: 1_796_000_000,
  public_key_sha256: "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=",
}

const failed = (status: number, type: string, detail?: string): Problem => ({
  type: `/problems/${type}`,
  title: "Refused",
  status,
  ...(detail ? { detail } : {}),
})

test("a viewer reads nothing, and an operator and an admin read the identity", () => {
  assert.equal(readsIdentity(sessionOf("viewer")), false)
  assert.equal(readsIdentity(sessionOf("operator")), true)
  assert.equal(readsIdentity(sessionOf("admin")), true)
  assert.deepEqual(identityRow(sessionOf("viewer"), { kind: "ready", answer: { kind: "absent" } }), { kind: "viewer" })
  assert.deepEqual(identityRow(sessionOf("admin"), { kind: "loading" }), { kind: "loading" })
})

test("the identity in force gives its facts, Replace to an admin, and the admin line to an operator", () => {
  const read = { kind: "ready", answer: { kind: "made", identity: IDENTITY } } as const
  assert.deepEqual(identityRow(sessionOf("admin"), read), {
    kind: "state",
    state: "made",
    identity: IDENTITY,
    problem: null,
    actions: ["replace"],
    adminOnly: false,
  })
  assert.deepEqual(identityRow(sessionOf("operator"), read), {
    kind: "state",
    state: "made",
    identity: IDENTITY,
    problem: null,
    actions: [],
    adminOnly: true,
  })
})

test("a node with no identity gives Make to an admin alone", () => {
  const read = { kind: "ready", answer: { kind: "absent" } } as const
  const admin = identityRow(sessionOf("admin"), read)
  const operator = identityRow(sessionOf("operator"), read)
  assert.ok(admin.kind === "state" && operator.kind === "state")
  assert.equal(admin.state, "absent")
  assert.deepEqual(admin.actions, ["make"])
  assert.deepEqual(operator.actions, [])
  assert.equal(operator.adminOnly, true)
})

test("an identity that does not read keeps its problem and gives Replace to an admin", () => {
  const unreadable = failed(503, "transfer-identity-unreadable", "the key of pki/transfer-client/2 does not match")
  const row = identityRow(sessionOf("admin"), { kind: "failed", problem: unreadable })
  assert.deepEqual(row, {
    kind: "state",
    state: "unreadable",
    identity: null,
    problem: unreadable,
    actions: ["replace"],
    adminOnly: false,
  })
})

test("a store that did not open, a busy store, a server without the route and any other failure", () => {
  const unopened = failed(503, "transfer-identity-unopened", "pki/transfer-client/ has the mode 0755")
  assert.deepEqual(identityRow(sessionOf("admin"), { kind: "failed", problem: unopened }), {
    kind: "unopened",
    problem: unopened,
  })
  assert.deepEqual(
    identityRow(sessionOf("operator"), { kind: "failed", problem: failed(503, "transfer-identity-busy") }),
    {
      kind: "busy",
    },
  )
  assert.deepEqual(identityRow(sessionOf("admin"), { kind: "failed", problem: failed(404, "not-found") }), {
    kind: "hidden",
  })
  const other = failed(500, "internal")
  assert.deepEqual(identityRow(sessionOf("admin"), { kind: "failed", problem: other }), {
    kind: "failed",
    problem: other,
  })
})

test("the read takes a 404 absent for a state and throws each other problem", async () => {
  const client = new QueryClient()
  const run = async (answer: () => Response) => {
    const { send } = stubFetch(answer)
    const { queryFn } = identityQuery(send)
    return queryFn({ signal: new AbortController().signal, queryKey: [], client, meta: undefined })
  }
  assert.deepEqual(await run(() => json(IDENTITY)), { kind: "made", identity: IDENTITY })
  assert.deepEqual(await run(() => problem(404, { type: "/problems/transfer-identity-absent", title: "None" })), {
    kind: "absent",
  })
  await assert.rejects(
    run(() => problem(503, { type: "/problems/transfer-identity-busy", title: "Busy" })),
    (error: Problem) => error.type === "/problems/transfer-identity-busy",
  )
})

test("an error of a read again comes before the identity of before", () => {
  const busy = failed(503, "transfer-identity-busy")
  const answer = { kind: "made", identity: IDENTITY } as const
  assert.deepEqual(identityRead(answer, busy), { kind: "failed", problem: busy })
  assert.deepEqual(identityRead(answer, null), { kind: "ready", answer })
  assert.deepEqual(identityRead(undefined, null), { kind: "loading" })
})

const made = (replaced: boolean): Result<TransferIdentityMade> => ({
  ok: true,
  data: { ...IDENTITY, replaced },
  etag: undefined,
})
const refused = (problem: Problem): Result<TransferIdentityMade> => ({ ok: false, problem })
const phrase = (key: string) => ({ key: `settings.transferIdentity.${key}`, values: {} })

test("a make and a replace that took say which one took, clear the doubt and give their identity", () => {
  assert.deepEqual(identityOutcome(made(false)), {
    notices: [{ kind: "done", phrase: phrase("made") }],
    doubt: "clear",
    made: IDENTITY,
    next: "close",
  })
  assert.deepEqual(identityOutcome(made(true)), {
    notices: [{ kind: "done", phrase: phrase("replaced") }],
    doubt: "clear",
    made: IDENTITY,
    next: "close",
  })
})

test("each answer that leaves the server open gives its words and a doubt", () => {
  const cases: [Problem, unknown][] = [
    [failed(409, "transfer-identity-exists"), { kind: "info", phrase: phrase("exists") }],
    [failed(429, "busy"), { kind: "failedPhrase", phrase: phrase("makeBusy") }],
    [failed(503, "transfer-identity-busy"), { kind: "failedPhrase", phrase: phrase("storeBusy") }],
    [failed(503, "transfer-identity-uncertain"), { kind: "warning", phrase: phrase("uncertain") }],
    [
      { type: NETWORK_PROBLEM_TYPE, title: "No answer", status: 0 },
      { kind: "warning", phrase: phrase("uncertain") },
    ],
    [
      { type: BAD_BODY_PROBLEM_TYPE, title: "Bad body", status: 0 },
      { kind: "warning", phrase: phrase("uncertain") },
    ],
    // A proxy that answers 502 or 504 with no problem document of the server.
    [
      { type: "about:blank", title: "Bad Gateway", status: 502 },
      { kind: "warning", phrase: phrase("uncertain") },
    ],
    [
      { type: "about:blank", title: "Gateway Timeout", status: 504 },
      { kind: "warning", phrase: phrase("uncertain") },
    ],
  ]
  for (const [answer, notice] of cases) {
    // An outcome that is not known keeps the question, which sends the same pin again.
    const next = (notice as { phrase: { key: string } }).phrase.key.endsWith(".uncertain") ? "sendAgain" : "close"
    assert.deepEqual(
      identityOutcome(refused(answer)),
      { notices: [notice], doubt: "set", made: null, next },
      answer.type,
    )
  }
})

test("a refusal that settles the request gives its words and keeps a doubt of before", () => {
  const unreadable = failed(
    409,
    "transfer-identity-unreadable",
    "the identity in force does not read: x. `{...}` makes",
  )
  const unopened = failed(503, "transfer-identity-unopened", "the store did not open: wrong mode")
  const forbidden = failed(403, "forbidden")
  const cases: [Problem, unknown][] = [
    // The words of the server give the API call, so the console gives its own.
    [unreadable, { kind: "failedPhrase", phrase: phrase("makeUnreadable") }],
    [unopened, { kind: "failed", problem: unopened }],
    [forbidden, { kind: "failed", problem: forbidden }],
    [
      { type: "about:blank", title: "Not Found", status: 404 },
      { kind: "failed", problem: { type: "about:blank", title: "Not Found", status: 404 } },
    ],
  ]
  for (const [answer, notice] of cases) {
    assert.deepEqual(
      identityOutcome(refused(answer)),
      { notices: [notice], doubt: "keep", made: null, next: "close" },
      answer.type,
    )
  }
})

test("another identity in force changes nothing, needs no toast, and the question reads again", () => {
  assert.deepEqual(identityOutcome(refused(failed(409, "transfer-identity-moved", "the pin in force is X"))), {
    notices: [],
    doubt: "keep",
    made: null,
    next: "readAgain",
  })
})

test("a change that did not take clears a doubt of before, because the identity of before stands", () => {
  assert.deepEqual(identityOutcome(refused(failed(503, "transfer-identity-unwritten"))), {
    notices: [{ kind: "failedPhrase", phrase: phrase("unwritten") }],
    doubt: "clear",
    made: null,
    next: "close",
  })
})

const OLD_READ = { kind: "ready", answer: { kind: "made", identity: IDENTITY } } as const
const NEW_PIN = "bmV3UGluOHcxYjRrNVEwRzdkWEo5YTJ5UWU2THdUM3I="
const NEW_READ = {
  kind: "ready",
  answer: { kind: "made", identity: { ...IDENTITY, public_key_sha256: NEW_PIN } },
} as const

test("the mark of a read is its pin, empty for no identity that reads, and null where it does not say", () => {
  assert.equal(identityMark(OLD_READ), IDENTITY.public_key_sha256)
  assert.equal(identityMark({ kind: "ready", answer: { kind: "absent" } }), "")
  assert.equal(identityMark({ kind: "failed", problem: failed(503, "transfer-identity-unreadable") }), "")
  assert.equal(identityMark({ kind: "failed", problem: failed(503, "transfer-identity-busy") }), null)
  assert.equal(identityMark({ kind: "loading" }), null)
})

test("a doubt knows nothing until a read ends after the answer, then says changed or unchanged", () => {
  const doubt = { before: IDENTITY.public_key_sha256, reads: 3 }
  // The read that the page held at the answer says nothing, also where its pin is new.
  assert.equal(doubtState(doubt, NEW_READ, 3), "unknown")
  assert.equal(doubtState(doubt, OLD_READ, 4), "unchanged")
  assert.equal(doubtState(doubt, NEW_READ, 4), "changed")
  assert.equal(doubtState(doubt, { kind: "failed", problem: failed(503, "transfer-identity-busy") }, 4), "unknown")
  assert.equal(doubtState({ before: "", reads: 0 }, OLD_READ, 1), "changed")
  // Past the bound, a read of the pin of before settles the doubt, and a read of a new pin still says
  // that it changed.
  const bounded = { ...doubt, bound: 5 }
  assert.equal(doubtState(bounded, OLD_READ, 5), "unchanged")
  assert.equal(doubtState(bounded, OLD_READ, 6), "settled")
  assert.equal(doubtState(bounded, NEW_READ, 6), "changed")
  assert.equal(actionsHeld(false, doubt, "unknown"), true)
  assert.equal(actionsHeld(false, doubt, "unchanged"), false)
  assert.equal(actionsHeld(false, null, null), false)
  assert.equal(actionsHeld(true, null, null), true)
})

test("the bound of a doubt passes a read in flight, and a change to no identity has its own words", async () => {
  const client = new QueryClient()
  client.setQueryData(keys.transferIdentity, OLD_READ.answer)
  assert.equal(doubtBound(client), 1)
  void client.fetchQuery({ queryKey: keys.transferIdentity, queryFn: () => new Promise(() => {}), staleTime: 0 })
  assert.equal(doubtBound(client), 2)
  await client.cancelQueries({ queryKey: keys.transferIdentity })
  assert.equal(DOUBT_BOUND_MS, 35_000)
  const unreadable = { kind: "failed", problem: failed(503, "transfer-identity-unreadable") } as const
  assert.equal(doubtWords("changed", unreadable), "changedNone")
  assert.equal(doubtWords("changed", { kind: "ready", answer: { kind: "absent" } }), "changedNone")
  assert.equal(doubtWords("changed", NEW_READ), "changed")
  assert.equal(doubtWords("unchanged", unreadable), "unchanged")
})

test("the question of a replace waits for its read, names the pin that goes and says when it changed", () => {
  const asked = IDENTITY.public_key_sha256
  const q = (read: Parameters<typeof identityMark>[0] | null, from = asked) =>
    replaceQuestion({ ...askQuestion(from), read })
  assert.deepEqual(q(null), { kind: "reading", moved: false })
  assert.deepEqual(q(OLD_READ), { kind: "ready", pin: asked, changed: false, moved: false, own: false })
  assert.deepEqual(q(NEW_READ), { kind: "ready", pin: NEW_PIN, changed: true, moved: false, own: false })
  const unreadable = { kind: "failed", problem: failed(503, "transfer-identity-unreadable") } as const
  assert.deepEqual(q(unreadable, ""), { kind: "ready", pin: null, changed: false, moved: false, own: false })
  assert.deepEqual(q(unreadable), { kind: "ready", pin: null, changed: true, moved: false, own: false })
  assert.deepEqual(q({ kind: "failed", problem: failed(503, "transfer-identity-busy") }), {
    kind: "blocked",
    moved: false,
    absent: false,
  })
  assert.deepEqual(q({ kind: "ready", answer: { kind: "absent" } }), { kind: "blocked", moved: false, absent: true })
})

test("the replace sends the pin of the read of the question, and null where the identity does not read", () => {
  const unreadable = { kind: "failed", problem: failed(503, "transfer-identity-unreadable") } as const
  assert.deepEqual(questionAsk(replaceQuestion({ ...askQuestion(""), read: OLD_READ })), {
    replace: true,
    pin: IDENTITY.public_key_sha256,
  })
  // Null is a pin too, never a member left out.
  assert.deepEqual(questionAsk(replaceQuestion({ ...askQuestion(""), read: unreadable })), { replace: true, pin: null })
  assert.equal(questionAsk(replaceQuestion(askQuestion(""))), null)
  assert.equal(questionAsk({ kind: "blocked", moved: true, absent: false }), null)
})

test("another identity in force reads again, and a failed read sends no pin of before", () => {
  const open = { ...askQuestion(IDENTITY.public_key_sha256), read: OLD_READ }
  const ask = { pin: IDENTITY.public_key_sha256 }
  const moved = nextQuestion(open, ask, "readAgain")
  assert.deepEqual(moved, {
    asked: IDENTITY.public_key_sha256,
    read: null,
    moved: true,
    afterResend: false,
    resend: null,
  })
  assert.ok(moved)
  assert.deepEqual(replaceQuestion(moved), { kind: "reading", moved: true })
  // The read shows the identity in force now, and the next click sends its pin.
  const shown = replaceQuestion({ ...moved, read: NEW_READ })
  assert.deepEqual(shown, { kind: "ready", pin: NEW_PIN, changed: true, moved: true, own: false })
  assert.deepEqual(questionAsk(shown), { replace: true, pin: NEW_PIN })
  // A read that fails blocks the action.
  const failedRead = replaceQuestion({
    ...moved,
    read: { kind: "failed", problem: failed(503, "transfer-identity-busy") },
  })
  assert.deepEqual(failedRead, { kind: "blocked", moved: true, absent: false })
  assert.equal(questionAsk(failedRead), null)
  assert.equal(nextQuestion(open, ask, "close"), null)
})

test("after an outcome that is not known, the question sends the same pin again with no read", () => {
  const open = { ...askQuestion(IDENTITY.public_key_sha256), read: OLD_READ }
  const again = nextQuestion(open, { pin: IDENTITY.public_key_sha256 }, "sendAgain")
  assert.ok(again)
  // A read of the page behind the question does not change what it sends.
  const behind = replaceQuestion({ ...again, read: NEW_READ })
  assert.deepEqual(behind, { kind: "resend", pin: IDENTITY.public_key_sha256 })
  assert.deepEqual(questionAsk(behind), { replace: true, pin: IDENTITY.public_key_sha256 })
  const none = nextQuestion(open, { pin: null }, "sendAgain")
  assert.ok(none)
  assert.deepEqual(questionAsk(replaceQuestion(none)), { replace: true, pin: null })
})

test("the change gives the doubt with the reads that ended at the answer, before the read again", async () => {
  const client = new QueryClient()
  client.setQueryData(keys.transferIdentity, OLD_READ.answer)
  assert.equal(identityReads(client), 1)
  const doubts: unknown[] = []
  const applied: unknown[] = []
  const { onSuccess } = identityChange((doubt) => doubts.push(doubt))
  const apply = async (change: unknown) => {
    applied.push(change)
  }
  const context = { client, meta: undefined }
  const before = IDENTITY.public_key_sha256
  // A read that started before the answer stops first, so it never counts as a read after it.
  void client.fetchQuery({ queryKey: keys.transferIdentity, queryFn: () => new Promise(() => {}), staleTime: 0 })
  await onSuccess(
    refused(failed(503, "transfer-identity-uncertain")),
    { ask: { replace: true, pin: before }, before },
    apply,
    context,
  )
  assert.equal(client.isFetching({ queryKey: keys.transferIdentity }), 0)
  assert.deepEqual(doubts, [{ before, reads: 1 }])
  assert.deepEqual(applied, [{ kind: "transfer-identity" }])
  // A make that took clears the doubt, and the read takes its identity at once.
  await onSuccess(made(true), { ask: { replace: true, pin: before }, before }, apply, context)
  assert.deepEqual(doubts.at(-1), null)
  assert.deepEqual(applied.at(-1), { kind: "transfer-identity", data: { kind: "made", identity: IDENTITY } })
  // A refusal that settles the request leaves the doubt as it is.
  await onSuccess(refused(failed(403, "forbidden")), { ask: { replace: true, pin: before }, before }, apply, context)
  assert.equal(doubts.length, 2)
  await onSuccess(
    refused(failed(503, "transfer-identity-unwritten")),
    { ask: { replace: true, pin: before }, before },
    apply,
    context,
  )
  assert.deepEqual(doubts.at(-1), null)
})

test("the link of the health opens the row on the tab Encryption of This node", () => {
  assert.deepEqual(settingStep("node", "transfer_identity", "listening"), { kind: "open", tab: "encryption" })
  assert.deepEqual(settingStep("node", "transfer_identity", "encryption"), {
    kind: "show",
    focus: ["setting-node-transfer_identity", "setting-node-transfer_identity-row", "section-encrypted"],
    mark: ["setting-node-transfer_identity-row", "section-encrypted"],
  })
  assert.deepEqual(settingStep("server", "transfer_identity", "general"), { kind: "drop" })
})

test("a refusal of the same pin sent again says that the identity in force is most likely yours", () => {
  const open = { ...askQuestion(IDENTITY.public_key_sha256), read: OLD_READ }
  const again = nextQuestion(open, { pin: IDENTITY.public_key_sha256 }, "sendAgain")
  assert.ok(again)
  const moved = nextQuestion(again, { pin: IDENTITY.public_key_sha256 }, "readAgain")
  assert.ok(moved)
  assert.equal(moved.afterResend, true)
  assert.deepEqual(replaceQuestion({ ...moved, read: NEW_READ }), {
    kind: "ready",
    pin: NEW_PIN,
    changed: true,
    moved: true,
    own: true,
  })
  // A first refusal names no replace of yours.
  const first = nextQuestion(open, { pin: IDENTITY.public_key_sha256 }, "readAgain")
  assert.ok(first)
  assert.equal(replaceQuestion({ ...first, read: NEW_READ }).kind === "ready", true)
  assert.deepEqual(replaceQuestion({ ...first, read: NEW_READ }), {
    kind: "ready",
    pin: NEW_PIN,
    changed: true,
    moved: true,
    own: false,
  })
})

test("after a refusal, no identity at all blocks with its own words, and one that does not read sends null", () => {
  const moved = nextQuestion(
    { ...askQuestion(IDENTITY.public_key_sha256), read: OLD_READ },
    { pin: IDENTITY.public_key_sha256 },
    "readAgain",
  )
  assert.ok(moved)
  const absent = replaceQuestion({ ...moved, read: { kind: "ready", answer: { kind: "absent" } } })
  assert.deepEqual(absent, { kind: "blocked", moved: true, absent: true })
  assert.equal(questionAsk(absent), null)
  const unreadable = replaceQuestion({
    ...moved,
    read: { kind: "failed", problem: failed(503, "transfer-identity-unreadable") },
  })
  assert.deepEqual(unreadable, { kind: "ready", pin: null, changed: true, moved: true, own: false })
  assert.deepEqual(questionAsk(unreadable), { replace: true, pin: null })
})
