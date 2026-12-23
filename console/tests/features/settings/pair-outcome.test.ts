// Each answer to a change of the PKCS #12 file with its password, and what the drawer does with it.
import assert from "node:assert/strict"
import { test } from "node:test"

import { pairOutcome } from "../../../features/settings/pair-outcome.ts"
import type { Result } from "../../../lib/api/client.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import type { Pkcs12Changed } from "../../../lib/api/secrets.ts"
import { english, laterWord } from "../../helpers.ts"

const phrase = (key: string, values: Record<string, string | number> = {}) => ({ key, values })
// The server always lists the warnings of the revision, also an empty list.
const done = (answer: Omit<Pkcs12Changed, "warnings">): Result<Pkcs12Changed> => ({
  ok: true,
  data: { warnings: [], ...answer },
  etag: undefined,
})
const refusedWith = (problem: Problem): Result<Pkcs12Changed> => ({ ok: false, problem })
const problemOf = (status: number, type: string, more: Partial<Problem> = {}): Problem => ({
  type,
  title: `the title of ${type}`,
  status,
  detail: "why",
  ...more,
})

const COMMAND = "api:4f1c0e2a9b7d3c51e8a6f402"
const IN_FORCE = {
  close: true,
  reread: "pkcs12",
  notices: [{ kind: "done", phrase: phrase("settings.pkcs12.inForce") }],
  error: null,
}

test("a 200 with a command closes the drawer, reads again, and toasts its revision", () => {
  assert.deepEqual(pairOutcome(done({ command: COMMAND, reload: "served", revision: 12 })), {
    close: true,
    reread: "pkcs12",
    notices: [{ kind: "saved", phrase: phrase("settings.pkcs12.saved.served"), revision: 12 }],
    error: null,
  })
  const later = laterWord<Pkcs12Changed["reload"]>("restarted")
  assert.deepEqual(pairOutcome(done({ command: COMMAND, reload: later, revision: 12 })).notices, [
    { kind: "saved", phrase: phrase("settings.pkcs12.saved.other"), revision: 12 },
  ])
})

test("a 200 whose reload failed warns, with the words of its reason on the second line", () => {
  const failed = (reason?: string | null) =>
    pairOutcome(done({ command: COMMAND, reload: "failed", revision: 12, reason: reason as never })).notices
  assert.deepEqual(failed("does_not_open"), [
    {
      kind: "warning",
      phrase: phrase("settings.pkcs12.saved.failed"),
      description: phrase("settings.secret.reason.does_not_open"),
    },
  ])
  assert.deepEqual(failed("later"), [
    {
      kind: "warning",
      phrase: phrase("settings.pkcs12.saved.failed"),
      description: phrase("settings.secret.reason.other", { reason: "later" }),
    },
  ])
  assert.deepEqual(failed(null), [{ kind: "warning", phrase: phrase("settings.pkcs12.saved.failed") }])
})

// The settings that wait for a restart give the toast of a save, after the toast of the change, also
// where the change was in force already or its reload failed.
test("each 200 that lists settings that wait for a restart adds the toast of a save", () => {
  const waits = { kind: "info", phrase: phrase("settings.waitsRestart", { count: 2 }) }
  const listed = { waits_for_restart: ["udp_workers", "tcp_backlog"] }
  assert.deepEqual(pairOutcome(done({ command: COMMAND, reload: "served", revision: 12, ...listed })).notices, [
    { kind: "saved", phrase: phrase("settings.pkcs12.saved.served"), revision: 12 },
    waits,
  ])
  assert.deepEqual(pairOutcome(done({ command: COMMAND, reload: "failed", revision: 12, ...listed })).notices, [
    { kind: "warning", phrase: phrase("settings.pkcs12.saved.failed") },
    waits,
  ])
  assert.deepEqual(pairOutcome(done({ reload: "served", revision: 12, ...listed })).notices, [
    { kind: "done", phrase: phrase("settings.pkcs12.inForce") },
    waits,
  ])
  assert.equal(pairOutcome(done({ command: COMMAND, reload: "served", revision: 12 })).notices.length, 1)
})

// The same file and password again, as after an answer that did not come: no command under the tag
// of now, and pkcs12-in-place under the tag of before.
test("a change that was in force already closes the drawer and says so", () => {
  assert.deepEqual(pairOutcome(done({ reload: "served", revision: 12 })), IN_FORCE)
  assert.deepEqual(pairOutcome(done({ command: null, reload: "served", revision: 12 })), IN_FORCE)
  assert.deepEqual(pairOutcome(refusedWith(problemOf(409, "/problems/pkcs12-in-place"))), IN_FORCE)
})

// A file that is no regular file, or that does not open with the password, names the file. The
// drawer keeps both values, and nothing reads again, because nothing changed.
test("a refusal of the file shows under the file, and one of the password under the password", () => {
  const file = problemOf(422, "/problems/invalid-configuration", { setting: "tls_pkcs12_file", file: "node.toml" })
  assert.deepEqual(pairOutcome(refusedWith(file)), {
    close: false,
    reread: null,
    notices: [],
    error: { kind: "server", field: "file", problem: file, lead: phrase("settings.pkcs12.fileRefused") },
  })
  for (const problem of [problemOf(422, "/problems/invalid-secret"), problemOf(413, "/problems/secret-too-long")]) {
    assert.deepEqual(pairOutcome(refusedWith(problem)).error, {
      kind: "server",
      field: "password",
      problem,
      lead: null,
    })
  }
  const same = pairOutcome(refusedWith(problemOf(409, "/problems/pkcs12-same-file")))
  assert.deepEqual(same.error, {
    kind: "phrase",
    phrase: phrase("settings.pkcs12.sameFile"),
    field: "file",
    retry: false,
  })
  assert.equal(same.reread, null)
})

test("a refusal of another setting shows the problem with no Try again, and a 429 with one", () => {
  const other = problemOf(422, "/problems/invalid-configuration", { setting: "acme_names" })
  assert.deepEqual(pairOutcome(refusedWith(other)).error, { kind: "failure", problem: other, retry: false })
  const busy = problemOf(429, "/problems/busy")
  assert.deepEqual(pairOutcome(refusedWith(busy)), {
    close: false,
    reread: null,
    notices: [],
    error: { kind: "failure", problem: busy, retry: true },
  })
})

// A stale tag, or a revision that landed after the check, reads node.toml again, so Try again sends
// the tag of now.
test("each answer that changed nothing or may have changed both has its words and its read", () => {
  const rows: [Problem, string, "pkcs12" | "settings" | null, boolean][] = [
    [problemOf(409, "/problems/stale-revision"), "stale", "settings", true],
    [problemOf(503, "/problems/configuration-moving"), "unwritten", "settings", true],
    [problemOf(503, "/problems/secret-unwritten"), "unwritten", null, true],
    [problemOf(409, "/problems/pkcs12-pending"), "pending", "pkcs12", true],
    [problemOf(409, "/problems/pkcs12-superseded"), "superseded", "pkcs12", false],
    [problemOf(503, "/problems/secret-uncertain"), "unknown", "pkcs12", false],
    [consoleProblem(NETWORK_PROBLEM_TYPE, "Failed to fetch"), "unknown", "pkcs12", false],
    [consoleProblem(BAD_BODY_PROBLEM_TYPE, "no revision"), "unknown", "pkcs12", false],
  ]
  for (const [problem, key, reread, retry] of rows) {
    assert.deepEqual(
      pairOutcome(refusedWith(problem)),
      {
        close: false,
        reread,
        notices: [],
        error: { kind: "phrase", phrase: phrase(`settings.pkcs12.${key}`), field: null, retry },
      },
      problem.type,
    )
  }
})

test("each phrase of the outcome has its words", () => {
  for (const key of ["inForce", "sameFile", "stale", "unwritten", "pending", "superseded", "unknown"]) {
    assert.equal(typeof english(`settings.pkcs12.${key}`), "string", key)
  }
  for (const key of ["served", "failed", "other"]) {
    assert.equal(typeof english(`settings.pkcs12.saved.${key}`), "string", key)
  }
})
