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
  readsIdentity,
  replaceQuestion,
} from "../../../features/settings/transfer-identity.ts"
import type { Result } from "../../../lib/api/client.ts"
import { keys } from "../../../lib/api/keys.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { TransferIdentityMade } from "../../../lib/api/transfer-identity.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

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
  assert.equal(readsIdentity("viewer"), false)
  assert.equal(readsIdentity("operator"), true)
  assert.equal(readsIdentity("admin"), true)
  assert.deepEqual(identityRow("viewer", { kind: "ready", answer: { kind: "absent" } }), { kind: "viewer" })
  assert.deepEqual(identityRow("admin", { kind: "loading" }), { kind: "loading" })
})

test("the identity in force gives its facts, Replace to an admin, and the admin line to an operator", () => {
  const read = { kind: "ready", answer: { kind: "made", identity: IDENTITY } } as const
  assert.deepEqual(identityRow("admin", read), {
    kind: "state",
    state: "made",
    identity: IDENTITY,
    problem: null,
    actions: ["replace"],
    adminOnly: false,
  })
  assert.deepEqual(identityRow("operator", read), {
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
  const admin = identityRow("admin", read)
  const operator = identityRow("operator", read)
  assert.ok(admin.kind === "state" && operator.kind === "state")
  assert.equal(admin.state, "absent")
  assert.deepEqual(admin.actions, ["make"])
  assert.deepEqual(operator.actions, [])
  assert.equal(operator.adminOnly, true)
})

test("an identity that does not read keeps its problem and gives Replace to an admin", () => {
  const unreadable = failed(503, "transfer-identity-unreadable", "the key of pki/transfer-client/2 does not match")
  const row = identityRow("admin", { kind: "failed", problem: unreadable })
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
  assert.deepEqual(identityRow("admin", { kind: "failed", problem: unopened }), { kind: "unopened", problem: unopened })
  assert.deepEqual(identityRow("operator", { kind: "failed", problem: failed(503, "transfer-identity-busy") }), {
    kind: "busy",
  })
  assert.deepEqual(identityRow("admin", { kind: "failed", problem: failed(404, "not-found") }), { kind: "hidden" })
  const other = failed(500, "internal")
  assert.deepEqual(identityRow("admin", { kind: "failed", problem: other }), { kind: "failed", problem: other })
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
  })
  assert.deepEqual(identityOutcome(made(true)), {
    notices: [{ kind: "done", phrase: phrase("replaced") }],
    doubt: "clear",
    made: IDENTITY,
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
    assert.deepEqual(identityOutcome(refused(answer)), { notices: [notice], doubt: "set", made: null }, answer.type)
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
    assert.deepEqual(identityOutcome(refused(answer)), { notices: [notice], doubt: "keep", made: null }, answer.type)
  }
})

test("a change that did not take clears a doubt of before, because the identity of before stands", () => {
  assert.deepEqual(identityOutcome(refused(failed(503, "transfer-identity-unwritten"))), {
    notices: [{ kind: "failedPhrase", phrase: phrase("unwritten") }],
    doubt: "clear",
    made: null,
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
  assert.deepEqual(replaceQuestion(asked, null), { kind: "reading" })
  assert.deepEqual(replaceQuestion(asked, OLD_READ), { kind: "ready", pin: asked, changed: false })
  assert.deepEqual(replaceQuestion(asked, NEW_READ), { kind: "ready", pin: NEW_PIN, changed: true })
  const unreadable = { kind: "failed", problem: failed(503, "transfer-identity-unreadable") } as const
  assert.deepEqual(replaceQuestion("", unreadable), { kind: "ready", pin: null, changed: false })
  assert.deepEqual(replaceQuestion(asked, unreadable), { kind: "ready", pin: null, changed: true })
  assert.deepEqual(replaceQuestion(asked, { kind: "failed", problem: failed(503, "transfer-identity-busy") }), {
    kind: "blocked",
  })
  assert.deepEqual(replaceQuestion(asked, { kind: "ready", answer: { kind: "absent" } }), { kind: "blocked" })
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
  await onSuccess(refused(failed(503, "transfer-identity-uncertain")), { replace: true, before }, apply, context)
  assert.equal(client.isFetching({ queryKey: keys.transferIdentity }), 0)
  assert.deepEqual(doubts, [{ before, reads: 1 }])
  assert.deepEqual(applied, [{ kind: "transfer-identity" }])
  // A make that took clears the doubt, and the read takes its identity at once.
  await onSuccess(made(true), { replace: true, before }, apply, context)
  assert.deepEqual(doubts.at(-1), null)
  assert.deepEqual(applied.at(-1), { kind: "transfer-identity", data: { kind: "made", identity: IDENTITY } })
  // A refusal that settles the request leaves the doubt as it is.
  await onSuccess(refused(failed(403, "forbidden")), { replace: true, before }, apply, context)
  assert.equal(doubts.length, 2)
  await onSuccess(refused(failed(503, "transfer-identity-unwritten")), { replace: true, before }, apply, context)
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
