import assert from "node:assert/strict"
import { test } from "node:test"

import type { SourceReport } from "../../../lib/api/blocklists.ts"
import {
  acceptOf,
  acceptQuestion,
  attemptOf,
  canChange,
  countParts,
  fetchedPhrase,
  intervalPhrase,
  isNotRunning,
  lastReadTime,
  passPhrase,
  rowLines,
  stateOf,
  totalsOf,
  unreadParts,
} from "../../../lib/blocklists/view.ts"
import { withZone } from "../../helpers.ts"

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
  return { id: "hagezi-pro", origin: "https://cdn.example/pro.txt", state: "ok", ...parts }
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
  assert.deepEqual(stateOf(source({ state: "paused" })), {
    key: "blocklists.stateOf.other",
    values: { state: "paused" },
    color: "ochre",
  })
})

test("attemptOf gives the word of each state of the last pass", () => {
  for (const state of ["read", "unchanged", "recompiled", "refused", "unreachable", "failed"]) {
    assert.deepEqual(attemptOf({ state, at: AT }), { key: `blocklists.attempt.${state}`, values: {} })
  }
})

test("attemptOf gives the word of the server for a state that it does not know", () => {
  assert.deepEqual(attemptOf({ state: "skipped", at: AT }), {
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
  assert.deepEqual(totalsOf(sources), { lists: 3, rules: 224_572, bytes: 5_200_000 })
})

test("totalsOf counts a source that serves nothing as a list with no rules", () => {
  assert.deepEqual(totalsOf([source({ state: "empty", serving: null })]), { lists: 1, rules: 0, bytes: 0 })
})

test("totalsOf gives zeros with no source", () => {
  assert.deepEqual(totalsOf([]), { lists: 0, rules: 0, bytes: 0 })
})

test("rowLines gives the problem, the same list, the unsaved list and the interval, in order", () => {
  const lines = rowLines(
    source({
      interval_minutes: 480,
      last_attempt: { state: "failed", at: AT, problem: "The body is not text", same_body_as: "light", stored: false },
    }),
  )
  assert.deepEqual(lines, [
    { kind: "server", text: "The body is not text" },
    { kind: "phrase", key: "blocklists.sameAs", values: { id: "light" }, color: null },
    { kind: "phrase", key: "blocklists.notStored", values: {}, color: "ochre" },
    { kind: "phrase", key: "blocklists.everyHours", values: { count: 8 }, color: null },
  ])
})

test("rowLines leaves out each line that does not apply", () => {
  assert.deepEqual(rowLines(source()), [])
  assert.deepEqual(rowLines(source({ last_attempt: { state: "read", at: AT, stored: true } })), [])
  assert.deepEqual(rowLines(source({ last_attempt: { state: "read", at: AT, problem: "", same_body_as: null } })), [])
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

test("acceptOf gives the line in place of the button for a refused source with no checksum", () => {
  const noChecksum = source({ state: "refused", last_attempt: { state: "refused", at: AT, refused: null } })
  assert.deepEqual(acceptOf(noChecksum), { kind: "no-checksum", line: { key: "blocklists.noChecksum", values: {} } })
  assert.deepEqual(acceptOf(source({ state: "refused" })), {
    kind: "no-checksum",
    line: { key: "blocklists.noChecksum", values: {} },
  })
})

test("acceptOf gives null for a source that is not refused", () => {
  assert.equal(acceptOf(source()), null)
  assert.equal(acceptOf(source({ state: "empty", last_attempt: { state: "refused", at: AT, refused: "b" } })), null)
})

test("acceptQuestion gives the question, the problem of the server and the button", () => {
  assert.deepEqual(acceptQuestion(REFUSED), {
    question: { key: "blocklists.askAccept", values: { id: "tiny" } },
    detail: {
      key: "blocklists.askAcceptDetail",
      values: { problem: "It holds 3 block rules, and the fewest this source is allowed is 10" },
    },
    button: "blocklists.askAcceptButton",
  })
})

test("acceptQuestion gives an empty problem when the server names none", () => {
  const question = acceptQuestion(source({ id: "tiny", state: "refused" }))
  assert.deepEqual(question.detail, { key: "blocklists.askAcceptDetail", values: { problem: "" } })
})

test("passPhrase of a done answer that serves gives the saved toast with the rules", () => {
  const answer = { kind: "done", source: source({ id: "tiny", serving: serving(3, 40) }) } as const
  assert.deepEqual(passPhrase("tiny", answer), {
    key: "blocklists.serves",
    values: { id: "tiny", count: 3 },
    toast: "saved",
    problem: null,
  })
})

test("passPhrase of a done answer that serves nothing gives the info toast with the problem", () => {
  assert.deepEqual(passPhrase("tiny", { kind: "done", source: REFUSED }), {
    key: "blocklists.servesNone",
    values: { id: "tiny" },
    toast: "info",
    problem: "It holds 3 block rules, and the fewest this source is allowed is 10",
  })
  assert.deepEqual(passPhrase("far", { kind: "done", source: source({ id: "far", state: "empty" }) }), {
    key: "blocklists.servesNone",
    values: { id: "far" },
    toast: "info",
    problem: null,
  })
})

test("passPhrase of a done answer takes the id of the report", () => {
  const answer = { kind: "done", source: source({ id: "hagezi-pro", serving: serving(5, 40) }) } as const
  assert.equal(passPhrase("other", answer).values.id, "hagezi-pro")
})

test("passPhrase of a running answer gives the info toast", () => {
  assert.deepEqual(passPhrase("tiny", { kind: "running", detail: "The pass goes on" }), {
    key: "blocklists.running",
    values: { id: "tiny" },
    toast: "info",
    problem: null,
  })
})

test("canChange is true for an operator and an admin only", () => {
  assert.equal(canChange("admin"), true)
  assert.equal(canChange("operator"), true)
  assert.equal(canChange("viewer"), false)
})

test("isNotRunning is true for a 503 only", () => {
  const problem = { type: "/problems/blocking-not-running", title: "Blocking does not run", status: 503 }
  assert.equal(isNotRunning(problem), true)
  assert.equal(isNotRunning({ ...problem, type: "/problems/pass-failed", status: 500 }), false)
  assert.equal(isNotRunning({ ...problem, type: "console/network", status: 0 }), false)
})
