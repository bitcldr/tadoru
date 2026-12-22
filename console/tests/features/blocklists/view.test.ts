import assert from "node:assert/strict"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import {
  acceptOf,
  acceptQuestion,
  afterPass,
  attemptOf,
  countParts,
  deleteAnswer,
  deleteKept,
  deleteReview,
  downloadProblem,
  fetchedPhrase,
  intervalPhrase,
  isNotRunning,
  lastReadTime,
  LONGEST_WAIT_MS,
  nextReadOf,
  nextReadWait,
  passPhrase,
  rowLabels,
  needsLook,
  troubledFirst,
  troubleLines,
  rowMenu,
  ruleParts,
  settingOffShown,
  stateInfoKey,
  stateOf,
  totalsOf,
  unreadParts,
  failureLines,
  unreachedPhrase,
} from "../../../features/blocklists/view.ts"
import { nextSend } from "../../../lib/drafts/write.ts"
import type { Entry } from "../../../lib/drafts/list-changes.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import { laterWord, readFixture, withZone } from "../../helpers.ts"

type Unread = NonNullable<SourceReport["serving"]>["counts"]["unread"]
type Counts = NonNullable<SourceReport["serving"]>["counts"]

const NO_UNREAD: Unread = { modifier: 0, regex: 0, wildcard: 0, leading_dot: 0, cosmetic: 0, url: 0, other: 0 }

const NO_COUNTS: Counts = {
  lines: 0,
  candidates: 0,
  duplicates: 0,
  ignored: 0,
  unsupported: 0,
  invalid: 0,
  cancelled: 0,
  cancels_unmatched: 0,
  unread: NO_UNREAD,
}

// 2026-10-19 01:40:12 UTC, which is 21:40:12 on 10-18 in New York.
const AT = 1_792_374_012

function source(parts: Partial<SourceReport> = {}): SourceReport {
  return {
    id: "hagezi-pro",
    action: "block",
    uploaded: false,
    origin: "https://cdn.example/pro.txt",
    state: "ok",
    ...parts,
  }
}

function serving(rules: number, bytes: number): NonNullable<SourceReport["serving"]> {
  return { rules, bytes, counts: NO_COUNTS }
}

const REFUSED = source({
  id: "tiny",
  origin: "lists/tiny.txt",
  state: "refused",
  last_attempt: {
    state: "refused",
    at: AT,
    problem: "It holds 3 block rules, and the fewest this source is allowed is 10",
    refused: "a".repeat(64),
  },
})

test("stateOf gives the word and the color of each state", () => {
  assert.deepEqual(stateOf(source()), { key: "blocklists.stateOf.ok", values: {}, color: "pine" })
  assert.deepEqual(stateOf(source({ state: "refused" })), {
    key: "blocklists.stateOf.refused",
    values: {},
    color: "crimson",
  })
  assert.deepEqual(stateOf(source({ state: "empty" })), {
    key: "blocklists.stateOf.empty",
    values: {},
    color: "crimson",
  })
})

test("stateOf gives the word of the server for a state that it does not know", () => {
  assert.deepEqual(stateOf(source({ state: laterWord("paused") })), {
    key: "blocklists.stateOf.other",
    values: { state: "paused" },
    color: "ochre",
  })
})

test("attemptOf gives the word of each state of the last pass", () => {
  for (const state of ["read", "unchanged", "recompiled", "refused", "unreachable", "failed"] as const) {
    assert.deepEqual(attemptOf({ state, at: AT }), { key: `blocklists.attempt.${state}`, values: {} })
  }
})

// "Refused" does not say what was refused, or whether the list still
// blocks, so it has a tip, and so does the old copy. The word of the last read has none.
test("stateInfoKey gives a tip to Refused", () => {
  assert.equal(stateInfoKey(stateOf(source({ state: "refused" })), "block"), "blocklists.stateInfo.refused")
  for (const action of ["block", "allow"] as const) {
    for (const state of ["ok", "empty"] as const) assert.equal(stateInfoKey(stateOf(source({ state })), action), null)
    for (const state of ["read", "unchanged", "recompiled", "refused", "unreachable", "failed"] as const) {
      assert.equal(stateInfoKey(attemptOf({ state, at: AT }), action), null)
    }
    assert.equal(stateInfoKey(attemptOf(undefined), action), null)
  }
})

// A list that allows blocks nothing, so the tip of its "Refused" in the
// State column says that its names can be blocked.
test("stateInfoKey gives the tip of an allow list to its Refused state", () => {
  assert.equal(stateInfoKey(stateOf(source({ state: "refused" })), "allow"), "blocklists.stateInfo.refusedAllow")
})

test("rowLabels gives Allows names to an allow entry alone", () => {
  assert.deepEqual(rowLabels({ id: "fixes", action: "allow" }), [{ key: "blocklists.label.allows", values: {} }])
  assert.deepEqual(rowLabels({ id: "ads", action: "block" }), [])
  assert.deepEqual(rowLabels({ id: "ads", action: null }), [])
  assert.deepEqual(rowLabels({ id: "ads" }), [])
})

test("rowLabels gives Uploaded to an uploaded list, before Allows names", () => {
  const uploaded = { key: "blocklists.label.uploaded", values: {} }
  assert.deepEqual(rowLabels({ id: "ours", path: "blocklists/ours.txt" }), [uploaded])
  assert.deepEqual(rowLabels({ id: "ours", path: "./blocklists/ours.txt", action: "allow" }), [
    uploaded,
    { key: "blocklists.label.allows", values: {} },
  ])
  assert.deepEqual(rowLabels({ id: "ours", path: "blocklists/theirs.txt" }), [])
})

test("rowLabels names an action that the console does not know", () => {
  assert.deepEqual(rowLabels({ id: "later", action: "redirect" }), [
    { key: "blocklists.label.actionOther", values: { action: "redirect" } },
  ])
})

test("attemptOf gives the word of the server for a state that it does not know", () => {
  assert.deepEqual(attemptOf({ state: laterWord("skipped"), at: AT }), {
    key: "blocklists.attempt.other",
    values: { state: "skipped" },
  })
})

test("attemptOf gives Not read yet with no last pass", () => {
  assert.deepEqual(attemptOf(undefined), { key: "blocklists.attempt.none", values: {} })
  assert.deepEqual(attemptOf(null), { key: "blocklists.attempt.none", values: {} })
})

test("lastReadTime gives the time of the last pass in the zone of the browser", () => {
  withZone("America/New_York", () => {
    assert.equal(lastReadTime({ state: "read", at: AT }), "10-18 21:40:12")
  })
  withZone("UTC", () => {
    assert.equal(lastReadTime({ state: "read", at: AT }), "10-19 01:40:12")
  })
})

test("lastReadTime gives null with no last pass", () => {
  assert.equal(lastReadTime(undefined), null)
  assert.equal(lastReadTime(null), null)
})

test("fetchedPhrase gives the time of the body in the zone of the browser", () => {
  withZone("America/New_York", () => {
    assert.deepEqual(fetchedPhrase({ ...serving(3, 40), fetched_at: AT }), {
      key: "blocklists.fetchedAt",
      values: { time: "10-18 21:40:12" },
    })
  })
})

test("fetchedPhrase gives null with no body or no time", () => {
  assert.equal(fetchedPhrase(undefined), null)
  assert.equal(fetchedPhrase(null), null)
  assert.equal(fetchedPhrase(serving(3, 40)), null)
  assert.equal(fetchedPhrase({ ...serving(3, 40), fetched_at: null }), null)
})

test("totalsOf sums the lists, the rules and the bytes", () => {
  const sources = [
    source({ serving: serving(224_000, 5_000_000) }),
    source({ id: "light", serving: serving(572, 200_000) }),
    source({ id: "far-away", state: "empty" }),
  ]
  const totals = totalsOf(sources)
  assert.deepEqual(totals, { lists: 3, rules: 224_572, bytes: 5_200_000, byAction: null })
  assert.deepEqual(ruleParts(totals), [{ key: "blocklists.totalRules", values: { count: 224_572 } }])
})

test("totalsOf sums the rules by action where a list allows", () => {
  const sources = [
    source({ serving: serving(224_572, 5_200_000) }),
    source({ id: "fixes", action: "allow", serving: serving(1_240, 40_000) }),
    source({ id: "far-away", state: "empty" }),
  ]
  const totals = totalsOf(sources)
  assert.deepEqual(totals, {
    lists: 3,
    rules: 225_812,
    bytes: 5_240_000,
    byAction: { block: 224_572, allow: 1_240 },
  })
  assert.deepEqual(ruleParts(totals), [
    { key: "blocklists.totalBlockRules", values: { count: 224_572 } },
    { key: "blocklists.totalAllowRules", values: { count: 1_240 } },
  ])
})

// The rules of an action that a newer server sends count in the sum, and in
// neither part of the header. A report with no action blocks.
test("totalsOf splits the rules where a list has another action, and counts its rules in neither part", () => {
  const later = source({ id: "later", action: laterWord("redirect"), serving: serving(5, 50) })
  const old = { ...source({ id: "old", serving: serving(7, 70) }), action: undefined } as unknown as SourceReport
  const totals = totalsOf([source({ serving: serving(10, 100) }), later, old])
  assert.deepEqual(totals, { lists: 3, rules: 22, bytes: 220, byAction: { block: 17, allow: 0 } })
  assert.equal(totalsOf([old]).byAction, null)
})

test("an allow list that serves nothing still splits the rules by action", () => {
  const totals = totalsOf([source({ serving: serving(10, 100) }), source({ id: "fixes", action: "allow" })])
  assert.deepEqual(totals.byAction, { block: 10, allow: 0 })
})

test("totalsOf counts a source that serves nothing as a list with no rules", () => {
  assert.deepEqual(totalsOf([source({ state: "empty", serving: null })]), {
    lists: 1,
    rules: 0,
    bytes: 0,
    byAction: null,
  })
})

test("totalsOf gives zeros with no source", () => {
  assert.deepEqual(totalsOf([]), { lists: 0, rules: 0, bytes: 0, byAction: null })
})

test("troubleLines gives the problem and then the unsaved list, and nothing that is no trouble", () => {
  const lines = troubleLines(
    source({
      interval_minutes: 480,
      last_attempt: { state: "failed", at: AT, problem: "The body is not text", same_body_as: "light", stored: false },
    }),
    "operator",
  )
  assert.deepEqual(lines, [
    { kind: "server", text: "The body is not text" },
    { kind: "phrase", key: "blocklists.notStored", values: {}, color: "ochre" },
  ])
})

test("troubleLines leaves out each line that does not apply", () => {
  assert.deepEqual(troubleLines(source(), "operator"), [])
  assert.deepEqual(troubleLines(source({ last_attempt: { state: "read", at: AT, stored: true } }), "operator"), [])
  assert.deepEqual(
    troubleLines(source({ last_attempt: { state: "read", at: AT, problem: "", same_body_as: null } }), "operator"),
    [],
  )
})

test("intervalPhrase gives hours for whole hours and minutes for the rest", () => {
  assert.deepEqual(intervalPhrase(480), { key: "blocklists.everyHours", values: { count: 8 } })
  assert.deepEqual(intervalPhrase(60), { key: "blocklists.everyHours", values: { count: 1 } })
  assert.deepEqual(intervalPhrase(90), { key: "blocklists.everyMinutes", values: { count: 90 } })
  assert.deepEqual(intervalPhrase(1), { key: "blocklists.everyMinutes", values: { count: 1 } })
})

test("intervalPhrase gives null with no interval", () => {
  assert.equal(intervalPhrase(undefined), null)
  assert.equal(intervalPhrase(null), null)
  assert.equal(intervalPhrase(0), null)
})

test("unreadParts gives one part for each shape above 0, in the order of the server", () => {
  assert.deepEqual(unreadParts({ ...NO_UNREAD, modifier: 9, regex: 22, leading_dot: 1, other: 4 }), [
    { key: "blocklists.unread.modifier", values: { count: 9 } },
    { key: "blocklists.unread.regex", values: { count: 22 } },
    { key: "blocklists.unread.leadingDot", values: { count: 1 } },
    { key: "blocklists.unread.other", values: { count: 4 } },
  ])
})

test("unreadParts gives no part when every shape is 0", () => {
  assert.deepEqual(unreadParts(NO_UNREAD), [])
})

test("countParts gives one part for each count above 0, with no unread shapes", () => {
  const counts: Counts = {
    ...NO_COUNTS,
    lines: 1000,
    candidates: 900,
    cancels_unmatched: 2,
    unread: { ...NO_UNREAD, regex: 5 },
  }
  assert.deepEqual(countParts(counts), [
    { key: "blocklists.counts.lines", values: { count: 1000 } },
    { key: "blocklists.counts.candidates", values: { count: 900 } },
    { key: "blocklists.counts.cancelsUnmatched", values: { count: 2 } },
  ])
  assert.deepEqual(countParts(NO_COUNTS), [])
})

test("acceptOf gives the checksum of a refused source", () => {
  assert.deepEqual(acceptOf(REFUSED), { kind: "accept", checksum: "a".repeat(64) })
})

// The server accepts the body that the record of the last pass holds as
// refused, whatever the state of the source. A gate that refuses an update
// keeps the old copy serving, so the state is ok.
test("acceptOf gives the checksum of a serving source whose last pass was refused", () => {
  const serving = source({ state: "ok", last_attempt: { state: "refused", at: AT, refused: "c".repeat(64) } })
  assert.deepEqual(acceptOf(serving), { kind: "accept", checksum: "c".repeat(64) })
})

// A host that does not answer keeps the checksum that an earlier pass
// refused, and the server still accepts it.
test("acceptOf gives the checksum that an unreachable pass keeps", () => {
  const empty = source({ state: "empty", last_attempt: { state: "unreachable", at: AT, refused: "d".repeat(64) } })
  assert.deepEqual(acceptOf(empty), { kind: "accept", checksum: "d".repeat(64) })
})

test("acceptOf gives no-checksum for a refused pass with no checksum", () => {
  const noChecksum = source({ state: "refused", last_attempt: { state: "refused", at: AT, refused: null } })
  assert.deepEqual(acceptOf(noChecksum), { kind: "no-checksum" })
  assert.deepEqual(acceptOf(source({ state: "refused" })), { kind: "no-checksum" })
  const serving = source({ state: "ok", last_attempt: { state: "refused", at: AT } })
  assert.deepEqual(acceptOf(serving), { kind: "no-checksum" })
})

test("acceptOf gives null for a source with no refused body", () => {
  assert.equal(acceptOf(source()), null)
  assert.equal(acceptOf(source({ last_attempt: { state: "read", at: AT } })), null)
  assert.equal(acceptOf(source({ state: "empty", last_attempt: { state: "unreachable", at: AT } })), null)
})

test("acceptQuestion gives the question and the problem of the server", () => {
  assert.deepEqual(acceptQuestion(REFUSED), {
    question: { key: "blocklists.askAccept", values: { id: "tiny" } },
    detail: {
      key: "blocklists.askAcceptDetail",
      values: { problem: "It holds 3 block rules, and the fewest this source is allowed is 10." },
    },
  })
})

// The words of the server start the description, and a second sentence
// follows them. So they start with a capital and end with a period.
test("acceptQuestion makes the problem of the server a sentence", () => {
  const ask = (problem: string) =>
    acceptQuestion(source({ id: "tiny", state: "refused", last_attempt: { state: "refused", at: AT, problem } })).detail
      .values.problem
  assert.equal(ask("it holds 3 block rules"), "It holds 3 block rules.")
  assert.equal(ask("The body is too big."), "The body is too big.")
  assert.equal(ask("Is the body cut?"), "Is the body cut?")
})

test("acceptQuestion gives the description without a problem when the server names none", () => {
  const none = { key: "blocklists.askAcceptDetailNone", values: {} }
  assert.deepEqual(acceptQuestion(source({ id: "tiny", state: "refused" })).detail, none)
  const empty = source({ id: "tiny", state: "refused", last_attempt: { state: "refused", at: AT, problem: "" } })
  assert.deepEqual(acceptQuestion(empty).detail, none)
})

test("passPhrase of a done answer that serves gives the saved toast with the rules", () => {
  const answer = { kind: "done", source: source({ id: "tiny", serving: serving(3, 40) }) } as const
  assert.deepEqual(passPhrase("tiny", answer, "operator"), {
    key: "blocklists.serves",
    values: { id: "tiny", count: 3 },
    toast: "saved",
    problem: null,
    detail: null,
  })
})

test("passPhrase of a done answer that serves nothing gives the info toast with the problem", () => {
  assert.deepEqual(passPhrase("tiny", { kind: "done", source: REFUSED }, "operator"), {
    key: "blocklists.servesNone",
    values: { id: "tiny" },
    toast: "info",
    problem: null,
    detail: ["It holds 3 block rules, and the fewest this source is allowed is 10"],
  })
  assert.deepEqual(passPhrase("far", { kind: "done", source: source({ id: "far", state: "empty" }) }, "operator"), {
    key: "blocklists.servesNone",
    values: { id: "far" },
    toast: "info",
    problem: null,
    detail: null,
  })
})

// The server keeps the old copy when the new body is refused, or when the
// host does not answer. The source still serves, but the refresh did not
// work, so the toast is not the saved one.
test("passPhrase of a serving source whose last pass did not work gives the info toast with the problem", () => {
  for (const state of ["refused", "unreachable", "failed"] as const) {
    const report = source({
      id: "tiny",
      serving: serving(12, 40),
      last_attempt: { state, at: AT, problem: "It holds 3 block rules" },
    })
    assert.deepEqual(passPhrase("tiny", { kind: "done", source: report }, "operator"), {
      key: "blocklists.keepsOld",
      values: { id: "tiny" },
      toast: "info",
      problem: null,
      detail: ["It holds 3 block rules"],
    })
  }
})

test("passPhrase of a serving source whose last pass worked gives the saved toast", () => {
  for (const state of ["read", "unchanged", "recompiled"] as const) {
    const report = source({ id: "tiny", serving: serving(12, 40), last_attempt: { state, at: AT } })
    assert.equal(passPhrase("tiny", { kind: "done", source: report }, "operator").toast, "saved")
  }
})

test("passPhrase of a done answer takes the id of the report", () => {
  const answer = { kind: "done", source: source({ id: "hagezi-pro", serving: serving(5, 40) }) } as const
  assert.equal(passPhrase("other", answer, "operator").values.id, "hagezi-pro")
})

test("passPhrase of a running answer gives the info toast", () => {
  assert.deepEqual(passPhrase("tiny", { kind: "running" }, "operator"), {
    key: "blocklists.running",
    values: { id: "tiny" },
    toast: "info",
    problem: null,
    detail: null,
  })
})

test("isNotRunning is true for a 503 blocking-not-running only", () => {
  const problem = { type: "/problems/blocking-not-running", title: "Blocking does not run", status: 503 }
  assert.equal(isNotRunning(problem), true)
  // A proxy in front of the server can answer 503 too.
  assert.equal(isNotRunning({ type: "about:blank", title: "Service Unavailable", status: 503 }), false)
  assert.equal(isNotRunning({ ...problem, type: "/problems/pass-failed", status: 500 }), false)
  assert.equal(isNotRunning({ ...problem, type: "console/network", status: 0 }), false)
})

const PASS_FAILED = { type: "/problems/pass-failed", title: "The pass failed", status: 500 }

test("afterPass of a done answer replaces the row of its id and keeps the order", () => {
  const sources = [source({ id: "a" }), source({ id: "tiny", state: "refused" }), source({ id: "c" })]
  const report = source({ id: "tiny", serving: serving(3, 40) })
  const next = afterPass(sources, { ok: true, data: { kind: "done", source: report }, etag: undefined })
  assert.deepEqual(
    next?.map((row) => row.id),
    ["a", "tiny", "c"],
  )
  assert.equal(next?.[1], report)
  assert.equal(next?.[0], sources[0])
  assert.equal(sources[1]?.state, "refused")
})

test("afterPass of a done answer for an id that the page does not show reads again", () => {
  const sources = [source({ id: "a" })]
  const report = source({ id: "new" })
  assert.equal(afterPass(sources, { ok: true, data: { kind: "done", source: report }, etag: undefined }), null)
})

test("afterPass of a running answer or a failure reads the whole list again", () => {
  const sources = [source({ id: "a" })]
  assert.equal(afterPass(sources, { ok: true, data: { kind: "running" }, etag: undefined }), null)
  assert.equal(afterPass(sources, { ok: false, problem: PASS_FAILED }), null)
  const another = { type: "/problems/another-body", title: "Another body", status: 409 }
  assert.equal(afterPass(sources, { ok: false, problem: another }), null)
})

// The setting Blocking of blocking.toml. Only false turns blocking off.
// An older server sends no key, and the schema allows null, so both
// read as on.
test("settingOffShown is true for enabled false alone", () => {
  assert.equal(settingOffShown({ enabled: false }), true)
  assert.equal(settingOffShown({ enabled: true }), false)
  assert.equal(settingOffShown({} as Parameters<typeof settingOffShown>[0]), false)
  assert.equal(settingOffShown({ enabled: null }), false)
})

// 2026-10-19 09:47:30 UTC, which is 05:47:30 on 10-19 in New York. AT, when
// the answer came and the clock of the page, is eight hours before it.
const NEXT = 1_792_403_250
const NEXT_MS = NEXT * SECOND_MS
const AT_MS = AT * SECOND_MS

const SOON = { key: "blocklists.nextReadSoon", values: {} }

test("nextReadOf gives the time of the next read in the zone of the browser", () => {
  withZone("America/New_York", () => {
    assert.equal(nextReadOf(source({ next_at: NEXT }), AT_MS, AT_MS), "10-19 05:47:30")
  })
  withZone("UTC", () => {
    assert.equal(nextReadOf(source({ next_at: NEXT }), AT_MS, AT_MS), "10-19 09:47:30")
  })
})

test("nextReadOf gives Soon where the server gives no time", () => {
  withZone("America/New_York", () => {
    assert.deepEqual(nextReadOf(source(), AT_MS, AT_MS), SOON)
    assert.deepEqual(nextReadOf(source({ next_at: null }), AT_MS, AT_MS), SOON)
  })
})

test("nextReadOf gives Soon for a time that passed while the page was open, and for a time that is now", () => {
  withZone("America/New_York", () => {
    assert.deepEqual(nextReadOf(source({ next_at: NEXT }), NEXT_MS + 1, AT_MS), SOON)
    assert.deepEqual(nextReadOf(source({ next_at: NEXT }), NEXT_MS, AT_MS), SOON)
    assert.equal(nextReadOf(source({ next_at: NEXT }), NEXT_MS - 1, AT_MS), "10-19 05:47:30")
  })
})

// The clock of the browser can be ahead of the clock of the server. A time
// that was behind the browser clock when the answer came did not pass while
// the page was open, so it shows as it is.
test("nextReadOf gives the time where it was behind the browser clock when the answer came", () => {
  withZone("America/New_York", () => {
    assert.equal(nextReadOf(source({ next_at: NEXT }), NEXT_MS + 60_000, NEXT_MS + 1), "10-19 05:47:30")
    assert.equal(nextReadOf(source({ next_at: NEXT }), NEXT_MS + 60_000, NEXT_MS), "10-19 05:47:30")
  })
})

test("nextReadOf gives nothing for a row with no report", () => {
  withZone("America/New_York", () => {
    assert.equal(nextReadOf(null, AT_MS, AT_MS), null)
  })
})

test("nextReadWait waits until the time of the next read", () => {
  assert.equal(nextReadWait(source({ next_at: NEXT }), AT_MS, AT_MS, AT_MS), NEXT_MS - AT_MS)
  assert.equal(nextReadWait(source({ next_at: NEXT }), AT_MS, AT_MS, NEXT_MS - 5), 5)
})

// The clock of the cell is behind the deadline, but the clock of the browser
// passed it, so the cell reads the clock at once and turns to Soon.
test("nextReadWait gives 0 for a time that the browser clock passed before the cell saw it", () => {
  assert.equal(nextReadWait(source({ next_at: NEXT }), AT_MS, AT_MS, NEXT_MS + 10), 0)
})

test("nextReadWait waits at most the longest wait of a timer", () => {
  const far = AT + 60 * 24 * 60 * 60
  assert.equal(nextReadWait(source({ next_at: far }), AT_MS, AT_MS, AT_MS), LONGEST_WAIT_MS)
  assert.equal(LONGEST_WAIT_MS, 2_147_483_647)
})

test("nextReadWait runs no timer where nothing can change", () => {
  assert.equal(nextReadWait(null, AT_MS, AT_MS, AT_MS), null)
  assert.equal(nextReadWait(source(), AT_MS, AT_MS, AT_MS), null)
  // The time passed: the cell says Soon, and stays so until the next read.
  assert.equal(nextReadWait(source({ next_at: NEXT }), NEXT_MS, AT_MS, NEXT_MS), null)
  // The time was behind the browser clock when the answer came, also where
  // the clock of the cell is older than the answer.
  assert.equal(nextReadWait(source({ next_at: NEXT }), NEXT_MS + 1, NEXT_MS + 1, NEXT_MS + 1), null)
  assert.equal(nextReadWait(source({ next_at: NEXT }), AT_MS, NEXT_MS + 1, NEXT_MS + 1), null)
})

// The menu of a row.
const UPLOADED = { id: "ours", path: "blocklists/ours.txt" }
const OTHER_PATH = { id: "local", path: "lists/local.txt" }
const AT_URL = { id: "pro", url: "https://cdn.example/pro.txt" }
const MIDDLE = { up: true, down: true }

test("rowMenu of an uploaded row has Download the file, Upload a new version and Delete, and no Remove", () => {
  for (const role of ["operator", "admin"] as const) {
    assert.deepEqual(rowMenu(UPLOADED, MIDDLE, role), ["edit", "moveUp", "moveDown", "download", "uploadNew", "delete"])
  }
  assert.deepEqual(rowMenu(UPLOADED, MIDDLE, "viewer"), ["download"])
})

test("rowMenu of a row with another path has Download the file and Remove", () => {
  assert.deepEqual(rowMenu(OTHER_PATH, { up: false, down: true }, "operator"), [
    "edit",
    "moveDown",
    "download",
    "remove",
  ])
  assert.deepEqual(rowMenu(OTHER_PATH, MIDDLE, "viewer"), ["download"])
})

test("rowMenu of a row at a web address has no item of the list file", () => {
  assert.deepEqual(rowMenu(AT_URL, { up: true, down: false }, "operator"), ["edit", "moveUp", "remove"])
  assert.deepEqual(rowMenu(AT_URL, MIDDLE, "viewer"), [])
})

test("rowMenu of a row that the draft added has no item of the list file, also at the place of an upload", () => {
  assert.deepEqual(rowMenu(null, MIDDLE, "operator"), ["edit", "moveUp", "moveDown", "remove"])
  assert.deepEqual(rowMenu(null, MIDDLE, "viewer"), [])
})

test("downloadProblem names the list, and reads again after a 404 or a 409 no-list-file", () => {
  const phrase = { key: "blocklists.downloadFailed", values: { id: "ours" } }
  const of = (status: number, type: string) => ({ type, title: "x", status })
  assert.deepEqual(downloadProblem(of(404, "/problems/not-found"), "ours"), { phrase, readAgain: true })
  assert.deepEqual(downloadProblem(of(409, "/problems/no-list-file"), "ours"), { phrase, readAgain: true })
  assert.deepEqual(downloadProblem(of(503, "/problems/busy"), "ours"), { phrase, readAgain: false })
  assert.deepEqual(downloadProblem(of(409, "/problems/stale-revision"), "ours"), { phrase, readAgain: false })
})

// The review of "Delete" and its answers.
const FACT_LABELS = ["blocklists.review.list", "blocklists.dialog.action", "blocklists.review.where"]

test("deleteReview of a block list with no group names the list, its action and its file", () => {
  const review = deleteReview({ id: "ours", path: "blocklists/ours.txt" }, [])
  assert.deepEqual(review.line, { key: "blocklists.review.deleteLine", values: { id: "ours" } })
  assert.deepEqual(
    review.facts.map((fact) => fact.label.key),
    FACT_LABELS,
  )
  assert.deepEqual(review.facts, [
    { label: { key: "blocklists.review.list", values: {} }, value: "ours", mono: true },
    {
      label: { key: "blocklists.dialog.action", values: {} },
      value: { key: "blocklists.dialog.actionOf.block", values: {} },
    },
    { label: { key: "blocklists.review.where", values: {} }, value: "blocklists/ours.txt", mono: true },
  ])
  assert.deepEqual(review.notes, [{ key: "blocklists.askDeleteDetail", values: {} }])
})

test("deleteReview of an allow list says that other lists can block its names, and names one group", () => {
  const review = deleteReview({ id: "fixes", path: "./blocklists/fixes.txt", action: "allow" }, ["kids"])
  assert.deepEqual(review.facts[1]?.value, { key: "blocklists.dialog.actionOf.allow", values: {} })
  assert.equal(review.facts[2]?.value, "./blocklists/fixes.txt")
  assert.deepEqual(review.notes, [
    { key: "blocklists.askDeleteDetailAllow", values: {} },
    { key: "blocklists.askDeleteGroups", values: { count: 1, groups: "kids" } },
  ])
})

test("deleteReview names two groups in one line", () => {
  const review = deleteReview({ id: "ours", path: "blocklists/ours.txt" }, ["kids", "guests"])
  assert.deepEqual(review.notes[1], { key: "blocklists.askDeleteGroups", values: { count: 2, groups: "kids, guests" } })
})

test("deleteAnswer gives each outcome of the delete its place", () => {
  const of = (status: number, type: string) => ({ type, title: "x", status })
  assert.deepEqual(deleteAnswer({ kind: "saved", answer: { revision: 14, command: "api:1", warnings: [] } }, "ours"), {
    kind: "deleted",
    phrase: { key: "blocklists.deleted", values: { id: "ours" } },
    revision: 14,
  })
  assert.deepEqual(deleteAnswer({ kind: "failed", problem: of(404, "/problems/not-found") }, "ours"), {
    kind: "gone",
    phrase: { key: "blocklists.deleteGone", values: { id: "ours" } },
  })
  assert.deepEqual(deleteAnswer({ kind: "conflict", problem: of(409, "/problems/stale-revision") }, "ours"), {
    kind: "notice",
    phrase: { key: "blocklists.deleteStale", values: {} },
    readAgain: false,
  })
  assert.deepEqual(deleteAnswer({ kind: "unknown", problem: of(503, "/problems/still-writing") }, "ours"), {
    kind: "notice",
    phrase: { key: "blocklists.deleteUnknown", values: {} },
    readAgain: true,
  })
  const shared = of(409, "/problems/list-shared")
  assert.deepEqual(deleteAnswer({ kind: "failed", problem: shared }, "ours"), { kind: "refused", problem: shared })
  const group = of(422, "/problems/invalid-configuration")
  assert.deepEqual(deleteAnswer({ kind: "refused", problem: group, replay: false }, "ours"), {
    kind: "refused",
    problem: group,
  })
  assert.deepEqual(deleteAnswer({ kind: "aborted" }, "ours"), { kind: "aborted" })
})

// The key of a delete with an unknown outcome goes once a read shows that the
// delete landed, so a delete of a new list of the same name never replays the
// old 200.
test("deleteKept drops the key of a delete once a read holds no uploaded list of its id", () => {
  const kept = { key: "key-1", request: { id: "ours" }, etag: '"r2"' }
  const ours = { id: "ours", path: "blocklists/ours.txt" }
  const at = (entries: Entry[], etag: string | undefined = '"r2"') => ({ entries, etag })
  // The read of the key holds the list, so the key stays, also before a read and while one runs.
  assert.equal(deleteKept(kept, at([ours, OTHER_PATH])), kept)
  assert.equal(deleteKept(kept, null), kept)
  assert.equal(deleteKept(kept, at([ours], undefined)), kept)
  // A read without the list: the delete landed, and the key goes.
  const after = deleteKept(kept, at([OTHER_PATH]))
  assert.equal(after, null)
  // A read where ours reads another file holds no uploaded ours either.
  assert.equal(deleteKept(kept, at([{ id: "ours", path: "lists/ours.txt" }])), null)
  // A new upload of ours, then its delete: the send takes a new key and the new tag.
  assert.equal(deleteKept(after, at([ours], '"r4"')), null)
  const next = nextSend(after, { id: "ours" }, '"r4"')
  assert.notEqual(next.key, "key-1")
  assert.equal(next.etag, '"r4"')
})

// Another session can upload a new ours between the delete that landed and the next read of
// this page. That read still holds an uploaded ours, but its tag moved, so the key goes.
test("deleteKept drops the key of a delete once the read moved from its tag", () => {
  const kept = { key: "key-1", request: { id: "ours" }, etag: '"r5"' }
  const ours = { id: "ours", path: "blocklists/ours.txt" }
  assert.equal(deleteKept(kept, { entries: [ours], etag: '"r7"' }), null)
  const next = nextSend(deleteKept(kept, { entries: [ours], etag: '"r7"' }), { id: "ours" }, '"r7"')
  assert.notEqual(next.key, "key-1")
  assert.equal(next.etag, '"r7"')
})

// A pass that the server held to a public address, as an operator reads it: the words of its kind.
const INSIDE = {
  state: "unreachable" as const,
  at: AT,
  problem: "the list is at an address inside this network",
  unreached: "inside" as const,
}

test("unreachedPhrase has words for each kind of the schema, and other for a kind it does not know", () => {
  const schema = readFixture().components?.schemas?.UnreachedKind as { enum?: unknown[] } | undefined
  const kinds = (schema?.enum ?? []).filter((kind) => typeof kind === "string")
  assert.equal(kinds.length, 11)
  for (const kind of kinds) {
    assert.deepEqual(unreachedPhrase({ state: "unreachable", at: AT, unreached: kind as typeof INSIDE.unreached }), {
      key: `blocklists.unreached.${kind}`,
      values: { kind },
    })
  }
  const later = { state: "unreachable", at: AT, unreached: "tunnel" } as unknown as typeof INSIDE
  assert.deepEqual(unreachedPhrase(later), { key: "blocklists.unreached.other", values: { kind: "tunnel" } })
  assert.equal(unreachedPhrase({ state: "refused", at: AT, problem: "3 rules" }), null)
  assert.equal(unreachedPhrase(undefined), null)
})

test("troubleLines gives the words of the kind to every role, and the text of the server to an admin alone", () => {
  const report = source({ state: "empty", last_attempt: INSIDE })
  const kind = { kind: "phrase", key: "blocklists.unreached.inside", values: { kind: "inside" }, color: null }
  assert.deepEqual(troubleLines(report, "operator"), [kind])
  assert.deepEqual(troubleLines(report, "viewer"), [kind])
  assert.deepEqual(troubleLines(report, "admin"), [kind, { kind: "server", text: INSIDE.problem }])
})

test("a pass with no kind, such as a refusal of a gate or a record of an older server, gives the text of the server", () => {
  for (const role of ["admin", "operator", "viewer"] as const) {
    const refused = source({ state: "refused", last_attempt: { state: "refused", at: AT, problem: "3 rules" } })
    // The server gave no checksum, so a line says that the copy cannot be accepted.
    assert.deepEqual(troubleLines(refused, role), [
      { kind: "server", text: "3 rules" },
      { kind: "phrase", key: "blocklists.noChecksum", values: {}, color: null },
    ])
    assert.deepEqual(failureLines(refused.last_attempt, role), ["3 rules"])
  }
})

test("failureLines and the toast of a pass give the kind to every role, and the text of the server under it to an admin", () => {
  const kind = { key: "blocklists.unreached.inside", values: { kind: "inside" } }
  assert.deepEqual(failureLines(INSIDE, "operator"), [kind])
  assert.deepEqual(failureLines(INSIDE, "viewer"), [kind])
  assert.deepEqual(failureLines(INSIDE, "admin"), [kind, INSIDE.problem])
  // A kind with no text, which no server sends now, gives the kind alone to an admin.
  assert.deepEqual(failureLines({ ...INSIDE, problem: null }, "admin"), [kind])
  assert.deepEqual(failureLines({ state: "read", at: AT }, "operator"), [])
  const empty = source({ state: "empty", last_attempt: INSIDE })
  assert.deepEqual(passPhrase("hagezi-pro", { kind: "done", source: empty }, "operator").detail, [kind])
  assert.deepEqual(passPhrase("hagezi-pro", { kind: "done", source: empty }, "admin").detail, [kind, INSIDE.problem])
  const kept = source({ last_attempt: INSIDE })
  assert.deepEqual(passPhrase("hagezi-pro", { kind: "done", source: kept }, "operator"), {
    key: "blocklists.keepsOld",
    values: { id: "hagezi-pro" },
    toast: "info",
    problem: null,
    detail: [kind],
  })
  assert.equal(passPhrase("hagezi-pro", { kind: "done", source: source() }, "admin").detail, null)
})

test("a list whose last read failed serves its old copy, and says so", () => {
  for (const state of ["refused", "unreachable", "failed"] as const) {
    const word = stateOf(source({ last_attempt: { state, at: AT } }))
    assert.deepEqual(word, { key: "blocklists.stateOf.old", values: {}, color: "ochre" }, state)
    assert.equal(stateInfoKey(word, "block"), "blocklists.stateInfo.old")
  }
  assert.equal(stateOf(source({ last_attempt: { state: "unchanged", at: AT } })).color, "pine")
  // A list that serves nothing says that first.
  assert.equal(stateOf(source({ state: "refused", last_attempt: { state: "refused", at: AT } })).color, "crimson")
})

test("the lists that need a look come first, and each part keeps the order of the file", () => {
  const row = (id: string, parts: Partial<SourceReport> | null) => ({
    id,
    report: parts === null ? null : source({ id, ...parts }),
  })
  const rows = [
    row("a", {}),
    row("dead", { state: "empty" }),
    row("new", null),
    row("old", { last_attempt: { state: "failed", at: AT } }),
    row("b", {}),
    row("unsaved", { last_attempt: { state: "read", at: AT, stored: false } }),
  ]
  assert.deepEqual(
    troubledFirst(rows).map(({ id }) => id),
    ["dead", "old", "unsaved", "a", "new", "b"],
  )
  assert.equal(needsLook(null), false, "a list that the server did not read yet")
})

test("the menu starts with Refresh for a list that the server reported", () => {
  const place = { up: false, down: false }
  assert.deepEqual(rowMenu({ id: "a", url: "https://a.example/" }, place, "admin", source()), [
    "refresh",
    "edit",
    "remove",
  ])
  const refused = source({ last_attempt: { state: "refused", at: AT, refused: "c".repeat(64) } })
  assert.deepEqual(rowMenu({ id: "a", url: "https://a.example/" }, place, "admin", refused).slice(0, 2), [
    "refresh",
    "accept",
  ])
  assert.deepEqual(rowMenu({ id: "a", url: "https://a.example/" }, place, "viewer", source()), [])
})
