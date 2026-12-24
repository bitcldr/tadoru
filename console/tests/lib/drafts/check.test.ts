import assert from "node:assert/strict"
import { test } from "node:test"

import type { Result } from "../../../lib/api/client.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../../lib/api/problem.ts"
import { type CheckedChange, checkServerSettings } from "../../../lib/api/settings.ts"
import {
  afterCheck,
  afterReadRun,
  type Check,
  checkLines,
  checkOutcome,
  checkRefusal,
  type CheckRun,
  checkSignal,
  checkStart,
  closeCheck,
  dropCheck,
  labeledProblem,
  NO_CHECK,
  restartLine,
  shownProblem,
  waitsForRestart,
} from "../../../lib/drafts/check.ts"
import { type Change, type Draft, editDraft, newDraft } from "../../../lib/drafts/draft.ts"
import { afterSave, saveRequest } from "../../../lib/drafts/outcome.ts"
import { serverTag } from "../../helpers.ts"

const PASSED: CheckedChange = {
  revision: 41,
  unchanged: false,
  waits_for_restart: [],
  results_owed: false,
  warnings: [],
}

const NONE = { words: [], cut: false }

function passed(extra: Partial<CheckedChange> = {}): Result<CheckedChange> {
  return { ok: true, data: { ...PASSED, ...extra }, etag: undefined }
}

function refused(problem: Partial<Problem> & { status: number }): Result<CheckedChange> {
  return { ok: false, problem: { type: "/problems/invalid-configuration", title: "Invalid", ...problem } }
}

function change(key: string, restart = false): Change {
  return { key, old: 1, new: 2, restart }
}

// Fills the bytes with one number for each call, so each key is known and
// each call gives another key.
function counter() {
  let next = 0
  return (bytes: Uint8Array): Uint8Array => {
    bytes.fill(next % 256)
    next += 1
    return bytes
  }
}

const INVALID: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }

function editedDraft(input: string): Draft {
  return editDraft(newDraft({ max_retries: 2 }, serverTag(41)), "max_retries", input)
}

test("checkStart sends the body and the guard of the save, and the save sends the key of the check", () => {
  const random = counter()
  const start = checkStart(NO_CHECK, editedDraft("4"), [], random)
  assert.ok(start.request && start.draft)
  assert.deepEqual(start.request.body, { max_retries: 4 })
  assert.equal(start.request.guard.ifMatch, serverTag(41))
  assert.equal(start.request.token, start.run.token)
  assert.deepEqual(start.run, { token: 1, open: true, check: { kind: "checking" } })
  // The key goes in checked, and pending stays as it was.
  assert.deepEqual(start.draft.checked, { key: start.request.guard.idempotencyKey, body: { max_retries: 4 } })
  assert.equal(start.draft.pending, null)
  const saved = saveRequest(start.draft, [], random)
  assert.equal(saved?.pending.key, start.request.guard.idempotencyKey)
  // An edit that changes the body gives the save a new key.
  const other = saveRequest(editDraft(start.draft, "max_retries", "5"), [], random)
  assert.notEqual(other?.pending.key, start.request.guard.idempotencyKey)
})

test("a check never replaces the key of a save with no answer", () => {
  const random = counter()
  // A save of B gets no answer, so its key waits in pending.
  const first = saveRequest(editedDraft("4"), [], random)
  assert.ok(first)
  const unknown = afterSave("server", { draft: first.draft, conflicts: [], unknown: false }, first.pending, {
    kind: "unknown",
    problem: consoleProblem(NETWORK_PROBLEM_TYPE, "offline"),
  })
  assert.equal(unknown.draft.pending?.key, first.pending.key)
  // A check of B' takes another key, and pending stays.
  const start = checkStart(NO_CHECK, editDraft(unknown.draft, "max_retries", "5"), [], random)
  assert.ok(start.draft && start.request)
  assert.notEqual(start.request.guard.idempotencyKey, first.pending.key)
  assert.equal(start.draft.pending?.key, first.pending.key)
  // Back to B: the save sends the key of the first save.
  const back = saveRequest(editDraft(start.draft, "max_retries", "4"), [], random)
  assert.equal(back?.pending.key, first.pending.key)
  // A check of B also takes the key of the first save.
  const again = checkStart(start.run, editDraft(start.draft, "max_retries", "4"), [], random)
  assert.equal(again.request?.guard.idempotencyKey, first.pending.key)
})

test("each outcome of a save drops the key of the check", () => {
  const start = checkStart(NO_CHECK, editedDraft("99"), [], counter())
  assert.ok(start.draft)
  const sent = saveRequest(start.draft, [])
  assert.ok(sent)
  for (const outcome of [
    { kind: "refused" as const, problem: INVALID, replay: false },
    { kind: "saved" as const, revision: 42, stillStored: [] },
    { kind: "failed" as const, problem: INVALID },
  ]) {
    const after = afterSave("server", { draft: sent.draft, conflicts: [], unknown: false }, sent.pending, outcome)
    assert.equal(after.draft.checked, undefined, outcome.kind)
  }
})

test("a form that cannot save sends no check, and the run is open with no check", () => {
  const draft = { ...editedDraft("4"), etag: undefined }
  const start = checkStart(NO_CHECK, draft, [])
  assert.equal(start.request, null)
  assert.equal(start.draft, draft)
  assert.deepEqual(start.run, { token: 1, open: true, check: null })
  assert.deepEqual(checkStart(NO_CHECK, editedDraft("4a"), []).run.check, null)
})

test("afterCheck shows the answer of the check that runs", () => {
  const start = checkStart(NO_CHECK, editedDraft("4"), [])
  assert.ok(start.request)
  const run = afterCheck(start.run, start.request.token, "server", passed())
  assert.equal(run.check?.kind, "accepted")
  assert.equal(run.token, start.run.token)
})

test("afterCheck drops a late answer after an edit, a read, a close and a save", () => {
  const start = checkStart(NO_CHECK, editedDraft("4"), [])
  assert.ok(start.request)
  const { token } = start.request
  const ended: [string, CheckRun][] = [
    ["edit", dropCheck(start.run, true)],
    ["save", dropCheck(start.run, false)],
    ["close", closeCheck(start.run, null).run],
    // A read while the review is open starts a new check.
    ["read", checkStart(start.run, editedDraft("4"), []).run],
  ]
  for (const [step, run] of ended) {
    assert.deepEqual(afterCheck(run, token, "server", passed()), run, step)
  }
  // A second answer of the same check is dropped too.
  const answered = afterCheck(start.run, token, "server", passed())
  assert.equal(afterCheck(answered, token, "server", refused(INVALID)), answered)
})

test("dropCheck and closeCheck end the run, and a save and a close close it", () => {
  const start = checkStart(NO_CHECK, editedDraft("4"), [])
  assert.deepEqual(dropCheck(start.run, true), { token: 2, open: true, check: null })
  assert.deepEqual(dropCheck(start.run, false), { token: 2, open: false, check: null })
  assert.deepEqual(closeCheck(start.run, null).run, { token: 2, open: false, check: null })
})

test("closeCheck turns the refused field of the check into the refusal of the form", () => {
  const run: CheckRun = {
    token: 3,
    open: true,
    check: { kind: "refused", field: "max_retries", problem: INVALID, provisional: false },
  }
  const closed = closeCheck(run, null)
  assert.deepEqual(closed.refusal, { field: "max_retries", problem: INVALID })
  assert.equal(closed.run.check, null)
  // A refusal with no field, and an accepted check, keep the refusal of the
  // form.
  const before = { field: "forwarders", problem: INVALID }
  const noField: CheckRun = { ...run, check: { kind: "refused", field: null, problem: INVALID, provisional: false } }
  assert.equal(closeCheck(noField, before).refusal, before)
  const accepted: CheckRun = {
    ...run,
    check: { kind: "accepted", provisional: false, already: null, waits: [], warnings: NONE },
  }
  assert.equal(closeCheck(accepted, null).refusal, null)
})

test("checkSignal has the deadline of one try of a save, and follows each signal", () => {
  const asked: number[] = []
  const deadline = new AbortController()
  const page = new AbortController()
  const signal = checkSignal([page.signal], (ms) => {
    asked.push(ms)
    return deadline.signal
  })
  assert.deepEqual(asked, [25_000])
  assert.equal(signal.aborted, false)
  deadline.abort()
  assert.equal(signal.aborted, true)
  const other = new AbortController()
  const stopped = checkSignal([other.signal, page.signal], () => new AbortController().signal)
  other.abort()
  assert.equal(stopped.aborted, true)
})

test("a passed change is accepted, with no earlier revision and no restart", () => {
  assert.deepEqual(checkOutcome("server", passed()), {
    kind: "accepted",
    provisional: false,
    already: null,
    waits: [],
    warnings: NONE,
  })
})

test("results_owed makes an accepted check provisional", () => {
  const check = checkOutcome("server", passed({ results_owed: true }))
  assert.equal(check?.kind, "accepted")
  assert.equal(check?.kind === "accepted" && check.provisional, true)
})

test("waits_for_restart gives the settings that wait", () => {
  const check = checkOutcome("node", passed({ waits_for_restart: ["udp_workers"] }))
  assert.deepEqual(check, {
    kind: "accepted",
    provisional: false,
    already: null,
    waits: ["udp_workers"],
    warnings: NONE,
  })
})

const MORE =
  "6 more warnings about zone transfers, catalog zones, NOTIFY and forwarded updates are not listed one by one. Fix the ones above first"
const WARNINGS: CheckedChange["warnings"] = [
  { file: "zones/home/zone.toml", code: "transfer_wide_network", detail: "a wide network" },
  { file: "server.toml", code: "more", detail: MORE },
  { file: "server.toml", code: "zone_reach_default", detail: "Zones take the default." },
  { file: "node.toml", code: "exposure_private_range", detail: "allow_recursion allows 10.0.0.0/8" },
]

function warningsOf(file: "server" | "node" | "blocking") {
  const check = checkOutcome(file, passed({ warnings: WARNINGS }))
  return check?.kind === "accepted" ? check.warnings : null
}

test("an accepted check keeps the warnings of the file of its form, as sentences", () => {
  assert.deepEqual(warningsOf("node")?.words, ["allow_recursion allows 10.0.0.0/8."])
  assert.deepEqual(warningsOf("server")?.words, ["Zones take the default."])
})

test("a cut list of the server says so for server.toml and node.toml, and never for blocking.toml", () => {
  assert.equal(warningsOf("server")?.cut, true)
  assert.equal(warningsOf("node")?.cut, true)
  assert.deepEqual(warningsOf("blocking"), NONE)
  const whole = checkOutcome("node", passed({ warnings: WARNINGS.filter(({ code }) => code !== "more") }))
  assert.equal(whole?.kind === "accepted" && whole.warnings.cut, false)
})

test("a server that sends no list of warnings gives none", () => {
  const old: Partial<CheckedChange> = { ...PASSED }
  delete old.warnings
  const check = checkOutcome("node", { ok: true, data: old as CheckedChange, etag: undefined })
  assert.deepEqual(check?.kind === "accepted" && check.warnings, NONE)
})

test("a key that names an applied change gives the revision of that save", () => {
  const check = checkOutcome("server", passed({ unchanged: true, command: "api:1", revision: 42 }))
  assert.deepEqual(check, { kind: "accepted", provisional: false, already: 42, waits: [], warnings: NONE })
  // Unchanged with no command writes what runs, and names no earlier save.
  const same = checkOutcome("server", passed({ unchanged: true }))
  assert.equal(same?.kind === "accepted" && same.already, null)
})

test("a 422 is refused with the field of its setting", () => {
  const check = checkOutcome("server", refused({ status: 422, setting: "forwarders[2]", file: "server.toml" }))
  assert.equal(check?.kind, "refused")
  assert.equal(check?.kind === "refused" && check.field, "forwarders")
  assert.equal(check?.kind === "refused" && check.provisional, false)
})

// The server refuses a change to memory under 128 MiB in node.toml, and names the
// setting that the change moved. The form shows the refusal under that field.
test("a 422 of node.toml that names a setting of the query log store goes under its field", () => {
  const detail =
    'a query log in memory needs telemetry_memory_mib of 128 MiB or more, and this change asks for 64 MiB. Raise telemetry_memory_mib to 128, or set telemetry_storage = "disk"'
  for (const setting of ["telemetry_storage", "telemetry_memory_mib"]) {
    const check = checkOutcome("node", refused({ status: 422, setting, file: "/etc/tadoru/node.toml", detail }))
    assert.equal(check?.kind === "refused" && check.field, setting)
    assert.equal(checkRefusal(check)?.field, setting)
    assert.equal(checkRefusal(check)?.problem.detail, detail)
  }
})

test("a 422 of the other file, or of a setting no field holds, has no field", () => {
  const other = checkOutcome("server", refused({ status: 422, setting: "udp_workers", file: "node.toml" }))
  assert.equal(other?.kind === "refused" && other.field, null)
  const member = checkOutcome("server", refused({ status: 422, setting: "forward[0].to", file: "server.toml" }))
  assert.equal(member?.kind === "refused" && member.field, "forward")
  const none = checkOutcome("server", refused({ status: 422 }))
  assert.equal(none?.kind === "refused" && none.field, null)
})

test("a refusal with results_owed is provisional", () => {
  const check = checkOutcome("server", refused({ status: 422, setting: "max_retries", results_owed: true }))
  assert.equal(check?.kind === "refused" && check.provisional, true)
  const frozen = checkOutcome("server", refused({ status: 409, type: "/problems/zone-frozen", results_owed: true }))
  assert.equal(frozen?.kind === "refused" && frozen.provisional, true)
})

test("a refusal of the body or the headers is refused with no field", () => {
  for (const status of [400, 413, 415]) {
    const check = checkOutcome("server", refused({ status, type: "/problems/bad-request" }))
    assert.equal(check?.kind === "refused" && check.field, null, String(status))
  }
})

test("a 409 other than stale-revision and unfinished is refused with no field", () => {
  for (const type of ["/problems/already-refused", "/problems/not-a-revision", "/problems/zone-frozen"]) {
    const check = checkOutcome("server", refused({ status: 409, type, setting: "max_retries" }))
    assert.equal(check?.kind, "refused", type)
    assert.equal(check?.kind === "refused" && check.field, null, type)
  }
})

test("only a 503, a network problem and a timeout say that the check did not finish", async () => {
  const answers: Problem[] = [
    { type: "/problems/still-checking", title: "Still checking", status: 503 },
    { type: "/problems/too-many-changes", title: "Too many", status: 503 },
    { type: "/problems/stopping", title: "Stopping", status: 503 },
    consoleProblem(NETWORK_PROBLEM_TYPE, "offline"),
  ]
  for (const problem of answers) {
    assert.deepEqual(checkOutcome("server", { ok: false, problem }), { kind: "unsettled", problem }, problem.type)
  }
  // The deadline of the check aborts the request, and request turns the
  // abort into the network problem.
  const timedOut = (async () => {
    throw new DOMException("The operation timed out.", "TimeoutError")
  }) as typeof fetch
  const result = await checkServerSettings(
    { max_retries: 4 },
    { ifMatch: serverTag(41), idempotencyKey: "k" },
    timedOut,
  )
  assert.equal(checkOutcome("server", result)?.kind, "unsettled")
})

test("a 404 or a 405 means that the server has no dry run, so there is no check", () => {
  for (const status of [404, 405]) {
    const problem: Problem = { type: "about:blank", title: "Not here", status }
    assert.equal(checkOutcome("server", { ok: false, problem }), null, String(status))
  }
  assert.deepEqual(checkLines(null, 1), [])
  // With no check, the restart line keeps the marks of the schema.
  assert.deepEqual(restartLine("node", null, [change("udp_workers", true)]), {
    key: "settings.restartLine",
    values: { count: 1 },
  })
})

test("any other problem fails with the words of the server and no line of its own", () => {
  const answers: Problem[] = [
    { type: "/problems/unfinished", title: "Unfinished", status: 409 },
    { type: "/problems/storage", title: "Storage", status: 500 },
    { type: "/problems/body-too-slow", title: "Too slow", status: 408 },
    { type: "/problems/too-many-attempts", title: "Wait", status: 429 },
  ]
  for (const problem of answers) {
    const check = checkOutcome("server", { ok: false, problem })
    assert.deepEqual(check, { kind: "failed", problem }, problem.type)
    assert.deepEqual(checkLines(check, 1), [], problem.type)
  }
})

test("checkRefusal gives the refused field, and nothing else", () => {
  const problem: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }
  assert.deepEqual(checkRefusal({ kind: "refused", field: "max_retries", problem, provisional: false }), {
    field: "max_retries",
    problem,
  })
  assert.equal(checkRefusal({ kind: "refused", field: null, problem, provisional: false }), null)
  assert.equal(checkRefusal({ kind: "checking" }), null)
  assert.equal(checkRefusal(null), null)
})

test("checkLines gives the answer, then the line of a provisional answer", () => {
  const problem: Problem = { type: "/problems/invalid-configuration", title: "Invalid", status: 422 }
  const keys = (check: Check | null) => checkLines(check, 2).map((line) => `${line.tone} ${line.phrase.key}`)
  assert.deepEqual(keys(null), [])
  assert.deepEqual(keys({ kind: "checking" }), ["busy settings.check.checking"])
  assert.deepEqual(keys({ kind: "accepted", provisional: false, already: null, waits: [], warnings: NONE }), [
    "pine settings.check.accepted",
  ])
  assert.deepEqual(keys({ kind: "accepted", provisional: true, already: null, waits: [], warnings: NONE }), [
    "pine settings.check.accepted",
    "ochre settings.check.provisional",
  ])
  assert.deepEqual(keys({ kind: "accepted", provisional: false, already: 42, waits: [], warnings: NONE }), [
    "pine settings.check.already",
  ])
  assert.deepEqual(keys({ kind: "refused", field: null, problem, provisional: true }), [
    "crimson settings.check.refused",
    "ochre settings.check.provisional",
  ])
  assert.deepEqual(keys({ kind: "unsettled", problem }), ["ochre settings.check.unsettled"])
  assert.deepEqual(checkLines({ kind: "checking" }, 1)[0]?.phrase.values, { count: 1 })
})

test("restartLine and waitsForRestart take the list of an accepted check of node.toml", () => {
  const changes = [change("udp_workers", true), change("metrics_listen", true), change("log_level")]
  const accepted: Check = {
    kind: "accepted",
    provisional: false,
    already: null,
    waits: ["udp_workers"],
    warnings: NONE,
  }
  assert.deepEqual(restartLine("node", accepted, changes), { key: "settings.check.waits", values: { count: 1 } })
  assert.equal(waitsForRestart("node", accepted, changes[0]!), true)
  // Turning metrics_listen on applies at once, so the server leaves it out.
  assert.equal(waitsForRestart("node", accepted, changes[1]!), false)
  // With no answer yet, the marks of the schema give the line and the rows.
  assert.deepEqual(restartLine("node", { kind: "checking" }, changes), {
    key: "settings.restartLine",
    values: { count: 2 },
  })
  assert.equal(waitsForRestart("node", null, changes[1]!), true)
  // An accepted check of node.toml with no setting that waits gives no line.
  const none: Check = { ...accepted, waits: [] }
  assert.equal(restartLine("node", none, changes), null)
})

test("restartLine and waitsForRestart take the list of an accepted check of server.toml", () => {
  const changes = [change("retention_days", true), change("max_retries")]
  const accepted: Check = {
    kind: "accepted",
    provisional: false,
    already: null,
    waits: ["retention_days"],
    warnings: NONE,
  }
  assert.deepEqual(restartLine("server", accepted, changes), { key: "settings.check.waits", values: { count: 1 } })
  assert.equal(waitsForRestart("server", accepted, changes[0]!), true)
  // A value set back to the one that the query log runs waits for nothing: the server gives an empty
  // list, so neither the line nor the row says "Applies after a restart", whatever the schema marks.
  const back: Check = { ...accepted, waits: [] }
  assert.equal(restartLine("server", back, changes), null)
  assert.equal(waitsForRestart("server", back, changes[0]!), false)
  // With no answer yet, the marks of the schema give the line and the rows.
  assert.deepEqual(restartLine("server", null, changes), { key: "settings.restartLine", values: { count: 1 } })
  assert.equal(waitsForRestart("server", null, changes[0]!), true)
  // The other files keep the marks of the schema.
  assert.equal(waitsForRestart("blocking", back, change("max_retries", true)), true)
})

test("a 403 is refused with no field, as the save refuses it", () => {
  const check = checkOutcome("server", refused({ status: 403, type: "/problems/forbidden", setting: "max_retries" }))
  assert.deepEqual(check, {
    kind: "refused",
    field: null,
    problem: { type: "/problems/forbidden", title: "Invalid", status: 403, setting: "max_retries" },
    provisional: false,
  })
})

test("a 409 zone-state is refused with no field, and provisional with results_owed", () => {
  const check = checkOutcome("server", refused({ status: 409, type: "/problems/zone-state", results_owed: true }))
  assert.equal(check?.kind === "refused" && check.field, null)
  assert.equal(check?.kind === "refused" && check.provisional, true)
})

test("a 409 stale-revision has its own line, and is no refusal", () => {
  const problem: Problem = { type: "/problems/stale-revision", title: "Stale", status: 409, current_revision: 44 }
  const check = checkOutcome("server", { ok: false, problem })
  assert.deepEqual(check, { kind: "stale", problem })
  assert.deepEqual(
    checkLines(check, 1).map((line) => `${line.tone} ${line.phrase.key}`),
    ["ochre settings.check.stale"],
  )
  assert.equal(checkRefusal(check), null)
  assert.equal(shownProblem(check, [change("max_retries")]), null)
})

// A stub of i18next that shows the key of each text and its values.
function stubT(key: string, values?: Record<string, unknown>): string {
  if (key === "settings.check.named") return `${String(values?.label)}: ${String(values?.detail)}`
  return `<${key}>`
}

// The server names ecs_network when ecs_send turns off alone, and its
// words start with a verb. The review shows the label of the field before
// them, above the list.
test("a refused check that names an unchanged field shows its label above the list", () => {
  const detail = "names a network, and ecs_send is off, so no query carries it"
  const check = checkOutcome("server", refused({ status: 422, file: "server.toml", setting: "ecs_network", detail }))
  assert.equal(check?.kind === "refused" && check.field, "ecs_network")
  const changes = [change("ecs_send")]
  const shown = labeledProblem("server", check, changes, stubT)
  assert.equal(shown?.title, "Invalid")
  assert.equal(shown?.detail, `<settingsFields.server.ecs_network.label>: ${detail}`)
  // The same refusal in a row of the list shows there, and not above it.
  assert.equal(labeledProblem("server", check, [...changes, change("ecs_network")], stubT), null)
  // With no detail, the label alone names the field under the title.
  const bare = checkOutcome("server", refused({ status: 422, file: "server.toml", setting: "ecs_network" }))
  assert.equal(labeledProblem("server", bare, changes, stubT)?.detail, "<settingsFields.server.ecs_network.label>")
})

test("labeledProblem keeps a problem with no field, and a failed check, as shownProblem gives them", () => {
  const changes = [change("max_retries")]
  const noField: Check = { kind: "refused", field: null, problem: { ...INVALID, detail: "No" }, provisional: false }
  assert.equal(labeledProblem("server", noField, changes, stubT), noField.problem)
  const failed: Check = { kind: "failed", problem: { ...INVALID, status: 500, detail: "Broke" } }
  assert.equal(labeledProblem("server", failed, changes, stubT), failed.problem)
  assert.equal(labeledProblem("server", null, changes, stubT), null)
})

test("shownProblem gives a refusal with no row in the list, and a failed check", () => {
  const changes = [change("max_retries")]
  const inRow: Check = { kind: "refused", field: "max_retries", problem: INVALID, provisional: false }
  assert.equal(shownProblem(inRow, changes), null)
  // A field of the form with no row: a change of one setting refused another.
  const otherRow: Check = { ...inRow, field: "upstream_timeout_ms" }
  assert.equal(shownProblem(otherRow, changes), INVALID)
  const noField: Check = { ...inRow, field: null }
  assert.equal(shownProblem(noField, changes), INVALID)
  const failed: Check = { kind: "failed", problem: INVALID }
  assert.equal(shownProblem(failed, changes), INVALID)
  assert.equal(
    shownProblem({ kind: "accepted", provisional: false, already: null, waits: [], warnings: NONE }, changes),
    null,
  )
  assert.equal(shownProblem(null, changes), null)
})

test("a read runs the check again only while the review is open and the draft can save", () => {
  const start = checkStart(NO_CHECK, editedDraft("4"), [])
  assert.deepEqual(afterReadRun(start.run, editedDraft("4"), []), { kind: "again" })
  // A read that leaves no change closes the run.
  const none = afterReadRun(start.run, newDraft({ max_retries: 2 }, serverTag(42)), [])
  assert.deepEqual(none, { kind: "closed", run: { token: 2, open: false, check: null } })
  // A read with no tag, a field that does not parse and a conflict that waits
  // close it too.
  assert.equal(afterReadRun(start.run, { ...editedDraft("4"), etag: undefined }, []).kind, "closed")
  assert.equal(afterReadRun(start.run, editedDraft("4a"), []).kind, "closed")
  const open = { key: "max_retries", mine: "4", revision: 43, pick: null }
  assert.equal(afterReadRun(start.run, editedDraft("4"), [open]).kind, "closed")
  // With the review closed, a read never sends a check.
  assert.deepEqual(afterReadRun(dropCheck(start.run, false), editedDraft("4"), []), {
    kind: "closed",
    run: { token: 3, open: false, check: null },
  })
})
