// One page of the server log and the rule of its poll.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  afterReset,
  applyCount,
  type CountStep,
  firstPage,
  foldOf,
  foldTo,
  freshLine,
  keepsFolds,
  type LogPage,
  lastLine,
  levelWord,
  lineTime,
  logRead,
  pageParts,
  pagerOf,
  pollOutcome,
  pollPlan,
  restartedAt,
  shownPollProblem,
} from "../../../features/server-log/lines.ts"
import type { LogAnswer, LogLine } from "../../../lib/api/logs.ts"
import { NEWEST } from "../../../lib/page-walk.ts"
import { withZone } from "../../helpers.ts"
import type { ServerLogFilters } from "../../../lib/polling/server-log-filters.ts"

// 2025-10-09 08:53:20.000 UTC. The tests run with TZ=UTC.
const NOW = 1_760_000_000_000
const ALL: ServerLogFilters = { level: "info", range: "all", size: 200 }

function line(seq: number, at = NOW - seq): LogLine {
  return { seq, at_ms: at, level: "info", target: "tadoru", line: `line ${seq}` }
}

function answer(parts: Partial<LogAnswer> = {}): LogAnswer {
  return {
    lines: [],
    more_newer: false,
    reset: false,
    gap: 0,
    lost: 0,
    stopped: false,
    newer: "e-10",
    oldest_at_ms: NOW - 3_600_000,
    ...parts,
  }
}

const page = (parts: Partial<LogAnswer> = {}): LogPage => firstPage(answer(parts))

test("the newest page sends the level and the size, and no since under Everything, no until and no cursor", () => {
  const read = logRead(ALL, null, NOW)
  assert.deepEqual(read, { level: "info", limit: 200 })
  assert.equal("until" in read, false)
})

test("a range sends since in whole seconds, rounded down, at the clock of the read", () => {
  const at = NOW + 999
  assert.equal(logRead({ ...ALL, range: "15m" }, null, at).since, 1_760_000_000 - 900)
  assert.equal(logRead({ ...ALL, range: "1h" }, null, at).since, 1_760_000_000 - 3600)
  assert.equal(logRead({ ...ALL, range: "24h" }, null, at).since, 1_760_000_000 - 86_400)
})

test("an older page sends its before with the filters of the walk", () => {
  assert.deepEqual(logRead({ level: "warn", range: "1h", size: 500 }, "e-42", NOW), {
    level: "warn",
    since: 1_760_000_000 - 3600,
    limit: 500,
    before: "e-42",
  })
})

test("a text and a source go with each read, a page and a count, and an empty one stays out", () => {
  const filters: ServerLogFilters = { ...ALL, text: "refused ", source: "tadoru::api" }
  assert.deepEqual(logRead(filters, null, NOW), { level: "info", limit: 200, text: "refused ", source: "tadoru::api" })
  assert.deepEqual(logRead(filters, "e-42", NOW), {
    level: "info",
    limit: 200,
    text: "refused ",
    source: "tadoru::api",
    before: "e-42",
  })
  const plan = pollPlan(page({ newer: "e-9" }), filters, { newest: false, atTop: true }, NOW)
  assert.equal(plan.kind, "count")
  if (plan.kind === "count") {
    assert.equal(plan.step.ask.text, "refused ")
    assert.equal(plan.step.ask.source, "tadoru::api")
  }
  const read = logRead({ ...ALL, text: "", source: "" }, null, NOW)
  assert.equal("text" in read, false)
  assert.equal("source" in read, false)
})

test("the first page keeps the cursors, the notes and an empty count", () => {
  const first = firstPage(
    answer({ lines: [line(9)], older: "e-9", lost: 3, stopped: true, reset: true, newer: "e-9", oldest_at_ms: 5 }),
  )
  assert.deepEqual(first, {
    lines: [line(9)],
    older: "e-9",
    lost: 3,
    stopped: true,
    oldestAt: 5,
    reset: true,
    fresh: { after: "e-9", count: 0, full: false, more: false },
  })
  const empty = firstPage(answer({ newer: undefined, oldest_at_ms: undefined }))
  assert.equal(empty.older, null)
  assert.equal(empty.oldestAt, null)
  assert.equal(empty.fresh.after, null)
})

test("a page with no line says why: empty, none, gone under Everything, and endRange under a range", () => {
  assert.equal(pageParts(page({ lines: [line(1)] }), true, "all"), "rows")
  assert.equal(pageParts(page({ lines: [line(1)] }), false, "1h"), "rows")
  assert.equal(pageParts(page(), true, "1h"), "empty")
  assert.equal(pageParts(page({ oldest_at_ms: undefined }), true, "all"), "none")
  assert.equal(pageParts(page(), false, "all"), "gone")
  assert.equal(pageParts(page(), false, "24h"), "endRange")
})

test("the last line names the oldest line of the ring where the ring, and not the range, ends the list", () => {
  const oldest = NOW - 3_600_000
  const last = page({ lines: [line(1)], oldest_at_ms: oldest })
  assert.deepEqual(lastLine(last, "all", NOW), { kind: "end", at: oldest })
  assert.deepEqual(lastLine(last, "24h", NOW), { kind: "end", at: oldest })
  assert.deepEqual(lastLine(last, "15m", NOW), { kind: "endRange" })
  assert.equal(lastLine(page({ lines: [line(1)], older: "e-1" }), "all", NOW), null)
  assert.equal(lastLine(page(), "all", NOW), null)
})

test("the time of a line has the time of day for the short ranges, and the day too for the long ones", () => {
  const at = Date.UTC(2026, 10, 12, 10, 2, 3, 45)
  withZone("UTC", () => {
    assert.deepEqual(lineTime(at, "15m"), { text: "10:02:03", full: "2026-11-12 10:02:03.045" })
    assert.equal(lineTime(at, "1h").text, "10:02:03")
    assert.equal(lineTime(at, "24h").text, "11-12 10:02:03")
    assert.equal(lineTime(at, "all").text, "11-12 10:02:03")
  })
})

// The time is in the zone of the browser, and the day moves with it.
test("the time of a line follows the time zone of the browser", () => {
  const late = Date.UTC(2026, 10, 12, 23, 30, 0, 5)
  withZone("Europe/Berlin", () => {
    assert.deepEqual(lineTime(late, "1h"), { text: "00:30:00", full: "2026-11-13 00:30:00.005" })
    assert.equal(lineTime(late, "all").text, "11-13 00:30:00")
  })
})

test("an error is crimson and a warning ochre, and no other level takes a state color", () => {
  assert.deepEqual(levelWord("error"), { key: "serverLog.level.error", color: "crimson" })
  assert.deepEqual(levelWord("warn"), { key: "serverLog.level.warn", color: "ochre" })
  assert.deepEqual(levelWord("info"), { key: "serverLog.level.info", color: null })
  assert.deepEqual(levelWord("debug"), { key: "serverLog.level.debug", color: "muted" })
  assert.deepEqual(levelWord("trace"), { key: "serverLog.level.trace", color: "muted" })
})

test("a line folds past 600 characters", () => {
  const at = (n: number) => "x".repeat(n)
  assert.deepEqual(foldOf(at(599)), { shown: at(599), hidden: "" })
  assert.deepEqual(foldOf(at(600)), { shown: at(600), hidden: "" })
  assert.deepEqual(foldOf(at(601)), { shown: at(600), hidden: "x" })
})

test("a line folds past 5 lines inside it, and at the shorter of the two cuts", () => {
  const five = ["a", "b", "c", "d", "e"].join("\n")
  assert.deepEqual(foldOf(five), { shown: five, hidden: "" })
  assert.deepEqual(foldOf(`${five}\nf`), { shown: five, hidden: "\nf" })
  const long = `${"y".repeat(700)}\nb\nc\nd\ne\nf`
  assert.deepEqual(foldOf(long), { shown: "y".repeat(600), hidden: long.slice(600) })
})

test("the fold never splits a character of two UTF-16 units", () => {
  const text = `${"x".repeat(599)}😀tail`
  const { shown, hidden } = foldOf(text)
  assert.equal(shown, `${"x".repeat(599)}😀`)
  assert.equal(hidden, "tail")
  assert.equal(shown + hidden, text)
})

const TOP = { newest: true, atTop: true }
const DOWN = { newest: true, atTop: false }
const OLDER = { newest: false, atTop: true }

test("the poll reads the newest page before its first read, for an empty ring and at its top", () => {
  assert.deepEqual(pollPlan(undefined, ALL, DOWN, NOW), { kind: "first" })
  assert.deepEqual(pollPlan(page({ newer: undefined }), ALL, OLDER, NOW), { kind: "first" })
  assert.deepEqual(pollPlan(page(), ALL, TOP, NOW), { kind: "first" })
})

test("elsewhere the poll counts from the cursor of the count before, for the rest of a page", () => {
  for (const place of [DOWN, OLDER]) {
    const plan = pollPlan(page({ newer: "e-10" }), { ...ALL, range: "1h" }, place, NOW)
    assert.deepEqual(plan, {
      kind: "count",
      step: {
        ask: { level: "info", since: 1_760_000_000 - 3600, limit: 200, after: "e-10" },
        after: "e-10",
        size: 200,
        probe: false,
      },
    })
  }
  const counted: LogPage = { ...page(), fresh: { after: "e-30", count: 50, full: false, more: true } }
  const plan = pollPlan(counted, ALL, DOWN, NOW)
  assert.equal(plan.kind === "count" && plan.step.ask.after, "e-30")
  assert.equal(plan.kind === "count" && plan.step.ask.limit, 150)
  assert.equal("before" in (plan.kind === "count" ? plan.step.ask : {}), false)
})

test("a full count that knows of more lines waits for a new read of the newest page", () => {
  const full: LogPage = { ...page(), fresh: { after: "e-99", count: 200, full: true, more: true } }
  assert.deepEqual(pollPlan(full, ALL, DOWN, NOW), { kind: "wait" })
  assert.deepEqual(pollPlan(full, ALL, TOP, NOW), { kind: "first" })
})

// A count that filled a page exactly knows of no more line, so the line says "200 new
// lines". The poll then asks for one line, so the line can turn into "More than 200".
test("a full count with no more lines probes for one line after it", () => {
  const full: LogPage = { ...page(), fresh: { after: "e-99", count: 200, full: true, more: false } }
  const plan = pollPlan(full, ALL, DOWN, NOW)
  assert.deepEqual(plan, {
    kind: "count",
    step: { ask: { level: "info", limit: 1, after: "e-99" }, after: "e-99", size: 200, probe: true },
  })
})

const step = (after: string, size = 200): CountStep => ({ ask: { after, limit: size }, after, size, probe: false })
const probe = (after: string): CountStep => ({ ask: { after, limit: 1 }, after, size: 200, probe: true })

test("a probe that finds a line marks more and keeps the count, and one that finds none probes again", () => {
  const full: LogPage = { ...page(), fresh: { after: "e-99", count: 200, full: true, more: false } }
  const found = applyCount(full, probe("e-99"), answer({ lines: [line(100)], newer: "e-100" }))
  assert.deepEqual(found.fresh, { after: "e-99", count: 200, full: true, more: true })
  assert.deepEqual(pollPlan(found, ALL, DOWN, NOW), { kind: "wait" })
  assert.equal(applyCount(full, probe("e-99"), answer({ newer: "e-99" })), full)
  const moved = applyCount(full, probe("e-99"), answer({ newer: "e-140" }))
  assert.deepEqual(moved.fresh, { after: "e-140", count: 200, full: true, more: false })
  assert.equal(pollPlan(moved, ALL, DOWN, NOW).kind, "count")
})

test("a count adds its lines and moves the cursor to its newer", () => {
  const newest = page({ newer: "e-10" })
  const once = applyCount(newest, step("e-10"), answer({ lines: [line(11), line(12)], newer: "e-12" }))
  assert.deepEqual(once.fresh, { after: "e-12", count: 2, full: false, more: false })
  const twice = applyCount(once, step("e-12"), answer({ lines: [line(13)], newer: "e-13" }))
  assert.deepEqual(twice.fresh, { after: "e-13", count: 3, full: false, more: false })
})

test("a count that the bound of 1 MiB cut goes on at the next poll, and a full count stops", () => {
  const newest = page({ newer: "e-10" })
  const cut = applyCount(newest, step("e-10", 3), answer({ lines: [line(11)], newer: "e-11", more_newer: true }))
  assert.deepEqual(cut.fresh, { after: "e-11", count: 1, full: false, more: true })
  assert.equal(pollPlan(cut, { ...ALL, size: 100 }, DOWN, NOW).kind, "count")
  const filled = applyCount(
    cut,
    step("e-11", 3),
    answer({ lines: [line(12), line(13)], newer: "e-13", more_newer: true }),
  )
  assert.deepEqual(filled.fresh, { after: "e-13", count: 3, full: true, more: true })
})

test("a count with no new line changes nothing, and a filtered poll moves past the lines it did not take", () => {
  const newest = page({ newer: "e-10" })
  assert.equal(applyCount(newest, step("e-10"), answer({ newer: "e-10" })), newest)
  const moved = applyCount(newest, step("e-10"), answer({ newer: "e-40" }))
  assert.deepEqual(moved.fresh, { after: "e-40", count: 0, full: false, more: false })
})

test("a count that started before a new read of the newest page changes nothing", () => {
  const read = page({ newer: "e-50" })
  assert.equal(applyCount(read, step("e-10"), answer({ lines: [line(11)], newer: "e-11" })), read)
})

test("a reset on a page with a cursor ends the walk and shows the restart, and nothing else does", () => {
  assert.deepEqual(afterReset(["e-1"], page({ reset: true })), { walk: NEWEST, restart: true })
  assert.deepEqual(afterReset(["e-1", "e-2"], page()), { walk: ["e-1", "e-2"], restart: false })
  assert.deepEqual(afterReset(["e-1"], undefined), { walk: ["e-1"], restart: false })
  assert.deepEqual(afterReset(NEWEST, page({ reset: true })), { walk: NEWEST, restart: false })
})

test("a newest line below the one that the page held is a new run of the server", () => {
  const held = page({ lines: [line(900), line(899)] })
  assert.equal(restartedAt(held, page({ lines: [line(12), line(11)] })), true)
  assert.equal(restartedAt(held, page({ lines: [line(901), line(900)] })), false)
  assert.equal(restartedAt(held, page({ lines: [line(900)] })), false)
  assert.equal(restartedAt(undefined, page({ lines: [line(1)] })), false)
  assert.equal(restartedAt(held, page()), false)
  assert.equal(restartedAt(page(), page({ lines: [line(1)] })), false)
})

// What the panel does with a poll, the problem that the poll bar shows,
// and the moves of the pager.
test("a count that found a new run restarts the walk, and a new read of the newest page only shows the note", () => {
  const problem = { type: "/problems/logs-unavailable", title: "No ring", status: 503 }
  assert.deepEqual(pollOutcome("restarted"), { restart: true, note: true, problem: null })
  assert.deepEqual(pollOutcome("newRun"), { restart: false, note: true, problem: null })
  assert.deepEqual(pollOutcome(problem), { restart: false, note: false, problem })
  assert.deepEqual(pollOutcome(null), { restart: false, note: false, problem: null })
})

test("a problem of a poll shows while the newest page is the one of its read", () => {
  const problem = { type: "/problems/logs-busy", title: "Busy", status: 429 }
  const newest = page({ lines: [line(1)] })
  assert.equal(shownPollProblem({ problem, newest }, newest), problem)
  assert.equal(shownPollProblem({ problem, newest }, page({ lines: [line(2)] })), null)
  assert.equal(shownPollProblem({ problem, newest: undefined }, newest), null)
  assert.equal(shownPollProblem(null, newest), null)
  assert.equal(shownPollProblem({ problem, newest }, undefined), null)
})

test("the pager moves from the walk and the page that shows, and hides for an empty newest page alone", () => {
  const withOlder = page({ lines: [line(9)], older: "e-9" })
  const last = page({ lines: [line(1)] })
  assert.deepEqual(pagerOf(NEWEST, withOlder), { shown: true, newer: null, older: ["e-9"], toNewest: false })
  assert.deepEqual(pagerOf(["e-9"], page({ lines: [line(5)], older: "e-5" })), {
    shown: true,
    newer: [],
    older: ["e-9", "e-5"],
    toNewest: true,
  })
  assert.deepEqual(pagerOf(["e-9", "e-5"], last), { shown: true, newer: ["e-9"], older: null, toNewest: true })
  assert.deepEqual(pagerOf(NEWEST, page()), { shown: false, newer: null, older: null, toNewest: false })
  assert.deepEqual(pagerOf(["e-9"], page()), { shown: true, newer: [], older: null, toNewest: true })
  assert.deepEqual(pagerOf(NEWEST, undefined), { shown: true, newer: null, older: null, toNewest: false })
})

test("the line of new lines counts them, says More than the size once a full count knows of more, and hides at 0", () => {
  const fresh = (count: number, full = false, more = false) => ({ after: "e-1", count, full, more })
  assert.equal(freshLine(fresh(0), 200), null)
  assert.deepEqual(freshLine(fresh(1), 200), { key: "serverLog.newLines", values: { count: 1 } })
  assert.deepEqual(freshLine(fresh(3, false, true), 200), { key: "serverLog.newLines", values: { count: 3 } })
  assert.deepEqual(freshLine(fresh(200, true), 200), { key: "serverLog.newLines", values: { count: 200 } })
  assert.deepEqual(freshLine(fresh(200, true, true), 200), { key: "serverLog.newMore", values: { size: 200 } })
})

test("a fold opens and closes one row, and gives the same set where nothing changes", () => {
  const none: ReadonlySet<number> = new Set()
  const one = foldTo(none, 7, true)
  assert.deepEqual([...one], [7])
  assert.deepEqual([...foldTo(one, 9, true)].sort(), [7, 9])
  assert.equal(foldTo(one, 7, true), one)
  assert.deepEqual([...foldTo(one, 7, false)], [])
  assert.equal(foldTo(none, 7, false), none)
  assert.deepEqual([...none], [])
})

// A find of the browser works within one part, so the cut goes back to a space.
test("the cut of 600 characters goes back to the last space, and stays at 600 with no space", () => {
  const words = Array.from({ length: 120 }, (_, i) => `word${i}`).join(" ")
  const { shown, hidden } = foldOf(words)
  assert.ok(shown.length <= 600)
  assert.ok(shown.endsWith(" "), shown.slice(-10))
  assert.ok(!/^\s/.test(hidden) && /^word\d+/.test(hidden), hidden.slice(0, 10))
  assert.equal(shown + hidden, words)
  assert.deepEqual(foldOf("z".repeat(650)), { shown: "z".repeat(600), hidden: "z".repeat(50) })
})

// A count carries the notes of the log, also with no new line.
test("a count carries the largest lost and a stop into the newest page", () => {
  const newest = page({ newer: "e-10", lost: 2 })
  const noted = applyCount(newest, step("e-10"), answer({ newer: "e-10", lost: 5, stopped: true }))
  assert.equal(noted.lost, 5)
  assert.equal(noted.stopped, true)
  assert.deepEqual(noted.fresh, newest.fresh)
  const lower = applyCount(noted, step("e-10"), answer({ newer: "e-10", lost: 1, stopped: false }))
  assert.equal(lower, noted)
  const counted = applyCount(newest, step("e-10"), answer({ lines: [line(11)], newer: "e-11", lost: 3 }))
  assert.equal(counted.lost, 3)
  assert.equal(counted.fresh.count, 1)
})

// A new read of the same page keeps the unfolded rows; a move and a new
// run of the server fold them.
test("a new read of the same page keeps the folds, and a move or a new run folds every line", () => {
  assert.equal(keepsFolds("reread"), true)
  assert.equal(keepsFolds("newest"), true)
  assert.equal(keepsFolds("move"), false)
  assert.equal(keepsFolds("newRun"), false)
})
