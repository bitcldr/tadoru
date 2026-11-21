// Each row of the table of answers of a secret (the design page "The New Settings" of the console,
// "The secret").
import assert from "node:assert/strict"
import { test } from "node:test"

import { type SecretChange, secretOutcome } from "../../../features/settings/secret-outcome.ts"
import type { Result } from "../../../lib/api/client.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { SecretChanged } from "../../../lib/api/secrets.ts"
import { NEW_SETTINGS_WORDS } from "../../fixtures/words/new-settings.ts"
import { english, laterWord } from "../../helpers.ts"

const phrase = (key: string, values: Record<string, string | number> = {}) => ({ key, values })
const done = (answer: SecretChanged): Result<SecretChanged> => ({ ok: true, data: answer, etag: undefined })
const refusedWith = (problem: Problem): Result<SecretChanged> => ({ ok: false, problem })
const problemOf = (status: number, type: string): Problem => ({
  type,
  title: `the title of ${type}`,
  status,
  detail: "why",
})

const REFUSED = problemOf(422, "/problems/secret-refused")
const INVALID = problemOf(422, "/problems/invalid-secret")
const TOO_LONG = problemOf(413, "/problems/secret-too-long")
const UNWRITTEN = problemOf(503, "/problems/secret-unwritten")
const UNCERTAIN = problemOf(503, "/problems/secret-uncertain")
const BUSY = problemOf(429, "/problems/busy")
const NETWORK = consoleProblem(NETWORK_PROBLEM_TYPE, "Failed to fetch")
const BAD_BODY = consoleProblem(BAD_BODY_PROBLEM_TYPE, "the answer of a change of a secret needs a string reload")

test("each reload of a 200 closes the drawer, reads again, and toasts its own words", () => {
  const rows: [SecretChanged["reload"], string][] = [
    ["served", "served"],
    ["next_request", "nextRequest"],
    ["none", "none"],
  ]
  for (const change of ["write", "clear"] as SecretChange[]) {
    const verb = change === "write" ? "saved" : "cleared"
    for (const [reload, key] of rows) {
      assert.deepEqual(
        secretOutcome(change, done({ reload })),
        {
          close: true,
          reread: true,
          notices: [{ kind: "done", phrase: phrase(`settings.secret.${verb}.${key}`) }],
          error: null,
        },
        `${change} ${reload}`,
      )
    }
  }
})

test("a 200 with a reload that this console does not know says that the password changed, and no more", () => {
  const later = laterWord<SecretChanged["reload"]>("restarted")
  assert.deepEqual(secretOutcome("write", done({ reload: later })).notices, [
    { kind: "done", phrase: phrase("settings.secret.saved.other") },
  ])
  assert.deepEqual(secretOutcome("clear", done({ reload: later })).notices, [
    { kind: "done", phrase: phrase("settings.secret.cleared.other") },
  ])
})

test("a 200 failed is a warning with the words of its reason, and a reason this console does not know comes as it is", () => {
  const reasons: [string, ReturnType<typeof phrase>][] = [
    ["does_not_open", phrase("settings.secret.reason.does_not_open")],
    ["refused", phrase("settings.secret.reason.refused")],
    ["moved", phrase("settings.secret.reason.moved")],
    ["expired", phrase("settings.secret.reason.other", { reason: "expired" })],
  ]
  for (const [reason, description] of reasons) {
    const answer = { reload: "failed", reason: laterWord<SecretChanged["reason"]>(reason) } as const
    const outcome = secretOutcome("write", done(answer))
    assert.equal(outcome.close, true, reason)
    assert.equal(outcome.reread, true, reason)
    assert.deepEqual(outcome.notices, [
      { kind: "warning", phrase: phrase("settings.secret.saved.failed"), description },
    ])
  }
  assert.deepEqual(secretOutcome("clear", done({ reload: "failed" })).notices, [
    { kind: "warning", phrase: phrase("settings.secret.cleared.failed") },
  ])
})

// The input keeps its value: the drawer stays, and the page does not clear it.
test("a refusal, a bad value and a value too long keep the drawer, with the words of the server, and read nothing", () => {
  for (const problem of [REFUSED, INVALID, TOO_LONG]) {
    assert.deepEqual(
      secretOutcome("write", refusedWith(problem)),
      { close: false, reread: false, notices: [], error: { kind: "server", problem } },
      problem.type,
    )
  }
})

test("a write that the server did not make keeps the drawer, with the words of the console and Try again", () => {
  assert.deepEqual(secretOutcome("write", refusedWith(UNWRITTEN)), {
    close: false,
    reread: false,
    notices: [],
    error: { kind: "phrase", phrase: phrase("settings.secret.unwritten"), retry: true },
  })
})

// A 503 secret-uncertain can mean that the server does not know whether the change took
// (decision 744), so the drawer keeps the value for a save again.
test("an uncertain write keeps the drawer and its value, says to look at the state, and reads again", () => {
  assert.deepEqual(secretOutcome("write", refusedWith(UNCERTAIN)), {
    close: false,
    reread: true,
    notices: [],
    error: { kind: "phrase", phrase: phrase("settings.secret.uncertain"), retry: false },
  })
})

test("the words of an uncertain write and of an uncertain clear claim neither", () => {
  const words = new Map(NEW_SETTINGS_WORDS.map(([key, text]) => [key, text]))
  for (const key of ["settings.secret.uncertain", "settings.secret.uncertainClear"]) {
    const text = english(key)
    assert.equal(typeof text, "string", key)
    assert.equal(text, words.get(key), key)
    assert.doesNotMatch(String(text), /\b(wrote|written|cleared|saved)\b/i, key)
  }
})

// The server can have written the value, so the state reads again. A save of the same value again
// is safe, so the line asks for it and has no Try again of its own.
test("a network problem, a timeout or a bad body keeps the drawer, asks to save again, and reads again", () => {
  for (const problem of [NETWORK, BAD_BODY]) {
    assert.deepEqual(
      secretOutcome("write", refusedWith(problem)),
      {
        close: false,
        reread: true,
        notices: [],
        error: { kind: "phrase", phrase: phrase("settings.secret.unknown"), retry: false },
      },
      problem.type,
    )
  }
})

test("any other problem keeps the drawer with the failure and Try again", () => {
  for (const problem of [BUSY, problemOf(500, "about:blank"), problemOf(403, "/problems/forbidden")]) {
    assert.deepEqual(
      secretOutcome("write", refusedWith(problem)),
      { close: false, reread: false, notices: [], error: { kind: "failure", problem } },
      problem.type,
    )
  }
})

// A clear has no drawer, so each failure is an error toast.
test("a clear shows each failure as an error toast, and reads again where the server can have cleared", () => {
  const rows: [Problem, boolean, object][] = [
    [REFUSED, false, { kind: "failed", problem: REFUSED }],
    [BUSY, false, { kind: "failed", problem: BUSY }],
    [UNWRITTEN, false, { kind: "failedPhrase", phrase: phrase("settings.secret.unwrittenClear") }],
    [NETWORK, true, { kind: "failedPhrase", phrase: phrase("settings.secret.unknownClear") }],
    [BAD_BODY, true, { kind: "failedPhrase", phrase: phrase("settings.secret.unknownClear") }],
  ]
  for (const [problem, reread, notice] of rows) {
    assert.deepEqual(
      secretOutcome("clear", refusedWith(problem)),
      { close: false, reread, notices: [notice], error: null },
      problem.type,
    )
  }
  assert.deepEqual(secretOutcome("clear", refusedWith(UNCERTAIN)), {
    close: false,
    reread: true,
    notices: [{ kind: "warning", phrase: phrase("settings.secret.uncertainClear") }],
    error: null,
  })
})
