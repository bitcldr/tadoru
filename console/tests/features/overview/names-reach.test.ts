import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import {
  type BlockedReach,
  blockedListNotes,
  blockedNotes,
  type ListReach,
  listNotes,
  listSample,
  namesNotes,
} from "../../../features/overview/names-reach.ts"
import { english, withZone } from "../../helpers.ts"

const HOUR_MS = 3_600_000
const FROM = Date.UTC(2026, 9, 18, 0)
const TO = FROM + 23 * HOUR_MS + 1_234

const at = (index: number) => FROM + index * HOUR_MS

function hour(index: number, queries: number): Hour {
  return {
    hour: at(index),
    queries,
    blocked: 0,
    cached: 0,
    failed: 0,
    counting: false,
    behind: false,
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
    kept: "all",
  }
}

// The hours of a day with questions in each hour from `first` to the end.
const busyFrom = (first: number) => Array.from({ length: 24 - first }, (_, index) => hour(first + index, 40))

test("a quiet night gives a later names_since and no note", () => {
  // The server keeps no bucket for an hour with no query, and can keep one with 0 queries.
  const hours = [hour(2, 0), ...busyFrom(7)]
  assert.deepEqual(namesNotes(hours, { from: FROM, to: TO, names_since: at(7), names_missing: false }, "24h"), [])
})

test("a list that the size bound cut gives the hour where it starts", () => {
  withZone("UTC", () => {
    const hours = busyFrom(0)
    const reach = { from: FROM, to: TO, names_since: at(10), names_missing: false }
    assert.deepEqual(namesNotes(hours, reach, "24h"), [{ key: "overview.top.reachSince", values: { time: "10:00" } }])
    assert.deepEqual(namesNotes(hours, reach, "7d"), [
      { key: "overview.top.reachSince", values: { time: "2026-10-18 10:00" } },
    ])
  })
})

test("hours counted with store_names off before names_since give the note", () => {
  withZone("UTC", () => {
    // The first six hours have questions and no list of names.
    const notes = namesNotes(busyFrom(0), { from: FROM, to: TO, names_since: at(6), names_missing: false }, "24h")
    assert.deepEqual(notes, [{ key: "overview.top.reachSince", values: { time: "06:00" } }])
  })
})

test("hours with store_names off after names_since give the note of names_missing", () => {
  withZone("UTC", () => {
    // Hours 10 to 12 have questions and no list. names_since is the first hour, so only
    // names_missing of the server says that later hours lost their names.
    const reach = { from: FROM, to: TO, names_since: at(0), names_missing: true }
    const missing = [{ key: "overview.top.reachMissing", values: { time: "00:00" } }]
    assert.deepEqual(namesNotes(busyFrom(0), reach, "24h"), missing)
    assert.deepEqual(namesNotes(busyFrom(0), reach, "7d"), [
      { key: "overview.top.reachMissing", values: { time: "2026-10-18 00:00" } },
    ])
    // The server knows it without the hours, so the note shows before the hours are read.
    assert.deepEqual(namesNotes(undefined, reach, "24h"), missing)
  })
})

test("hours lost before and after names_since give both notes, the older one first", () => {
  withZone("UTC", () => {
    const reach = { from: FROM, to: TO, names_since: at(6), names_missing: true }
    assert.deepEqual(namesNotes(busyFrom(0), reach, "24h"), [
      { key: "overview.top.reachSince", values: { time: "06:00" } },
      { key: "overview.top.reachMissing", values: { time: "06:00" } },
    ])
  })
})

test("names_missing false gives no note of later hours", () => {
  assert.deepEqual(namesNotes(busyFrom(0), { from: FROM, to: TO, names_since: at(0), names_missing: false }, "24h"), [])
})

test("names_missing without names_since gives no note of later hours", () => {
  // The server answers false where names_since is absent. A true there names no hour to start from.
  assert.deepEqual(namesNotes([], { from: FROM, to: TO, names_missing: true }, "24h"), [])
  assert.deepEqual(namesNotes(busyFrom(20), { from: FROM, to: TO, names_missing: true }, "24h"), [
    { key: "overview.top.reachNone", values: {} },
  ])
})

test("without the hours, only names_missing gives a note", () => {
  assert.deepEqual(namesNotes(undefined, { from: FROM, to: TO, names_since: at(6), names_missing: false }, "24h"), [])
  assert.deepEqual(namesNotes(undefined, { from: FROM, to: TO, names_missing: false }, "24h"), [])
})

test("a range with questions and no names_since says that the list holds none of them", () => {
  assert.deepEqual(namesNotes(busyFrom(20), { from: FROM, to: TO, names_missing: false }, "24h"), [
    { key: "overview.top.reachNone", values: {} },
  ])
})

test("a range with no questions and no names_since gives no note", () => {
  assert.deepEqual(namesNotes([], { from: FROM, to: TO, names_missing: false }, "24h"), [])
  assert.deepEqual(namesNotes([hour(4, 0)], { from: FROM, to: TO, names_missing: false }, "24h"), [])
})

test("an hour outside the range of the list read does not count", () => {
  // The hours were read one hour before the list, so they hold the hour before its range.
  const hours = [{ ...hour(0, 40), hour: FROM - HOUR_MS }, ...busyFrom(0)]
  assert.deepEqual(namesNotes(hours, { from: FROM, to: TO, names_since: at(0), names_missing: false }, "24h"), [])
  // A newer hour than the list read, with questions, does not count either.
  const later = [...busyFrom(5), hour(24, 40)]
  assert.deepEqual(namesNotes(later, { from: FROM, to: TO, names_since: at(5), names_missing: false }, "24h"), [])
  assert.deepEqual(namesNotes([hour(24, 40)], { from: FROM, to: TO, names_missing: false }, "24h"), [])
})

test("a body without names_missing, from an older server, gives no note of the later hours", () => {
  const reach = { from: FROM, to: TO, names_since: at(0) } as ListReach
  assert.deepEqual(namesNotes(busyFrom(0), reach, "24h"), [])
  assert.deepEqual(listNotes(reach, undefined, "24h"), [])
})

test("a list with no read yet has no note", () => {
  assert.deepEqual(listNotes(undefined, busyFrom(0), "24h"), [])
  assert.deepEqual(listNotes(undefined, undefined, "24h"), [])
})

test("a list whose hours are not read gives the note of names_missing alone", () => {
  withZone("UTC", () => {
    const reach = { from: FROM, to: TO, names_since: at(6), names_missing: true }
    assert.deepEqual(listNotes(reach, undefined, "24h"), [
      { key: "overview.top.reachMissing", values: { time: "06:00" } },
    ])
    assert.deepEqual(listNotes(reach, busyFrom(0), "24h"), [
      { key: "overview.top.reachSince", values: { time: "06:00" } },
      { key: "overview.top.reachMissing", values: { time: "06:00" } },
    ])
  })
})

test("each key of the note has a text", () => {
  for (const key of [
    "overview.top.reachSince",
    "overview.top.reachNone",
    "overview.top.reachMissing",
    "overview.top.blockedSince",
    "overview.top.blockedNone",
    "overview.top.blockedMissing",
    "overview.top.blockedInexact",
    "overview.top.noBlocked",
  ]) {
    assert.equal(typeof english(key), "string", key)
  }
  // The notes of the blocked names name an older release, which counted no list of them.
  assert.match(String(english("overview.top.blockedSince")), /An older Tadoru release/)
  assert.match(String(english("overview.top.blockedNone")), /An older Tadoru release/)
  assert.match(String(english("overview.top.blockedMissing")), /An older Tadoru release/)
  // The notes of hours that lack a list name the setting that keeps one query in N, which can keep no
  // row of an hour that the counts hold.
  for (const key of ["overview.top.blockedMissing", "overview.top.reachMissing"]) {
    assert.ok(String(english(key)).includes('"Keep one query in"'), key)
    assert.ok(String(english(key)).includes(String(english("settingsFields.server.keep_one_row_in.label"))), key)
  }
  // The note of exact names no cause, because the server does not say which one it is.
  assert.equal(
    english("overview.top.blockedInexact"),
    "Some hours of this range hold only part of their blocked names, or none.",
  )
})

// The hours of a day with blocked questions in each hour from `first` to the end, and questions in
// every hour.
const blockedFrom = (first: number) =>
  Array.from({ length: 24 }, (_, index) => ({ ...hour(index, 40), blocked: index >= first ? 5 : 0 }))

const blockedReach = (names_since: number | undefined, exact: boolean, names_missing = false): BlockedReach =>
  names_since === undefined
    ? { from: FROM, to: TO, exact, names_missing }
    : { from: FROM, to: TO, names_since, exact, names_missing }

test("the blocked names count the blocked questions of the hours, not all the questions", () => {
  // Every hour has questions, but blocking started at hour 8. So a later names_since lost nothing.
  assert.deepEqual(blockedNotes(blockedFrom(8), blockedReach(at(8), true), "24h"), [])
})

// Right after the upgrade, the older hours hold no list of blocked names, because an older release
// kept none. So the notes of the blocked names name that cause too, in keys of their own.
test("an hour with blocked questions before names_since gives the hour where the blocked list starts", () => {
  withZone("UTC", () => {
    assert.deepEqual(blockedNotes(blockedFrom(0), blockedReach(at(9), false), "24h"), [
      { key: "overview.top.blockedSince", values: { time: "09:00" } },
    ])
  })
})

test("blocked questions and no names_since give blockedNone", () => {
  assert.deepEqual(blockedNotes(blockedFrom(3), blockedReach(undefined, false), "24h"), [
    { key: "overview.top.blockedNone", values: {} },
  ])
})

test("a range with no blocked question and no names_since gives no note", () => {
  assert.deepEqual(blockedNotes(busyFrom(0), blockedReach(undefined, true), "24h"), [])
})

test("a list that is not exact, with no loss before names_since, says that it can miss names", () => {
  const inexact = [{ key: "overview.top.blockedInexact", values: {} }]
  assert.deepEqual(blockedNotes(blockedFrom(0), blockedReach(at(0), false), "24h"), inexact)
  // The server gives exact, so the note shows before the hours are read, and after a failed read.
  assert.deepEqual(blockedNotes(undefined, blockedReach(at(0), false), "24h"), inexact)
  assert.deepEqual(blockedNotes(undefined, blockedReach(undefined, false), "24h"), inexact)
})

// The lost hour before names_since makes exact false itself, so its note says it all.
test("a loss before names_since gives its own note and not the note of exact", () => {
  withZone("UTC", () => {
    const notes = blockedNotes(blockedFrom(0), blockedReach(at(4), false), "7d")
    assert.deepEqual(notes, [{ key: "overview.top.blockedSince", values: { time: "2026-10-18 04:00" } }])
  })
})

test("an hour with blocked questions outside the read of the blocked list does not count", () => {
  const before = { ...hour(0, 40), hour: FROM - HOUR_MS, blocked: 9 }
  assert.deepEqual(blockedNotes([before, ...blockedFrom(2)], blockedReach(at(2), true), "24h"), [])
})

test("blockedListNotes gives no note before the read of the blocked list", () => {
  assert.deepEqual(blockedListNotes(undefined, blockedFrom(0), "24h"), [])
  assert.deepEqual(blockedListNotes(blockedReach(at(0), false), undefined, "24h"), [
    { key: "overview.top.blockedInexact", values: {} },
  ])
})

// names_missing of the blocked names: a later hour with blocked questions and no list of blocked
// names, such as with store_names off, after a purge, or counted by an older release.
test("names_missing of the blocked names gives the hour after which their list has holes", () => {
  withZone("UTC", () => {
    const reach = blockedReach(at(0), false, true)
    const missing = [{ key: "overview.top.blockedMissing", values: { time: "00:00" } }]
    assert.deepEqual(blockedNotes(blockedFrom(0), reach, "24h"), missing)
    assert.deepEqual(blockedNotes(blockedFrom(0), reach, "30d"), [
      { key: "overview.top.blockedMissing", values: { time: "2026-10-18 00:00" } },
    ])
    // The server gives it, so the note shows before the hours are read, and after a failed read.
    assert.deepEqual(blockedNotes(undefined, reach, "24h"), missing)
    assert.deepEqual(blockedListNotes(reach, undefined, "24h"), missing)
  })
})

// exact is false where names_missing is true. The note of names_missing says that the list misses
// names, so the note of exact does not show beside it.
test("names_missing takes the place of the note of exact", () => {
  withZone("UTC", () => {
    // Blocking starts at hour 3, so no hour with blocked questions is before names_since.
    assert.deepEqual(blockedNotes(blockedFrom(3), blockedReach(at(3), false, true), "24h"), [
      { key: "overview.top.blockedMissing", values: { time: "03:00" } },
    ])
  })
})

test("hours lost before and after names_since of the blocked names give both notes, the older first", () => {
  withZone("UTC", () => {
    assert.deepEqual(blockedNotes(blockedFrom(0), blockedReach(at(5), false, true), "24h"), [
      { key: "overview.top.blockedSince", values: { time: "05:00" } },
      { key: "overview.top.blockedMissing", values: { time: "05:00" } },
    ])
  })
})

test("a cut list with no hole after names_since keeps the note of exact", () => {
  // An hour of more than 1000 blocked names: exact false, names_missing false, no hour before.
  assert.deepEqual(blockedNotes(blockedFrom(0), blockedReach(at(0), false, false), "24h"), [
    { key: "overview.top.blockedInexact", values: {} },
  ])
})

test("names_missing of the blocked names without names_since gives no note of later hours", () => {
  // The server answers false where names_since is absent. A true there names no hour to start from.
  assert.deepEqual(blockedNotes(blockedFrom(3), blockedReach(undefined, false, true), "24h"), [
    { key: "overview.top.blockedNone", values: {} },
  ])
  assert.deepEqual(blockedNotes(busyFrom(0), blockedReach(undefined, true, true), "24h"), [])
})

test("an older server without names_missing of the blocked names gives the note of exact", () => {
  const reach = { from: FROM, to: TO, names_since: at(0), exact: false } as BlockedReach
  assert.deepEqual(blockedNotes(blockedFrom(0), reach, "24h"), [{ key: "overview.top.blockedInexact", values: {} }])
  assert.deepEqual(blockedListNotes(reach, undefined, "24h"), [{ key: "overview.top.blockedInexact", values: {} }])
})

// A range with a sampled hour is never exact, so the note of exact would show on every server that
// keeps one query in N. The sample says why the list is an estimate, and `counts_alone` has its own
// note of loss.
const sampled = (kept: "one_in" | "mixed" | "counts_alone" | "all", names_since: number | undefined) => ({
  ...blockedReach(names_since, false),
  kept,
  ...(kept === "one_in" ? { one_in: 10 } : {}),
})

test("a sampled range with no lost hour gives no note of exact, and its sample note shows", () => {
  for (const kept of ["one_in", "mixed"] as const) {
    assert.deepEqual(blockedNotes(blockedFrom(0), sampled(kept, at(0)), "24h"), [], kept)
    assert.deepEqual(blockedNotes(undefined, sampled(kept, at(0)), "24h"), [], kept)
  }
  assert.deepEqual(listSample(sampled("one_in", at(0))), { key: "overview.sample.one", values: { n: 10 } })
  assert.deepEqual(listSample(sampled("mixed", at(0))), { key: "overview.sample.mixed", values: {} })
  assert.equal(listSample(undefined), null)
})

test("one_in with no blocked hour gives no note at all, so the list says nothing was blocked", () => {
  assert.deepEqual(blockedNotes(busyFrom(0), sampled("one_in", undefined), "24h"), [])
})

test("counts_alone gives its note on the blocked list, also without the hours", () => {
  const alone = [{ key: "overview.sample.alone", values: {} }]
  assert.deepEqual(blockedNotes(undefined, sampled("counts_alone", undefined), "24h"), alone)
  assert.deepEqual(blockedListNotes(sampled("counts_alone", undefined), undefined, "24h"), alone)
})

test("counts_alone gives its note on the other lists, only where no note of the hours shows", () => {
  const alone = [{ key: "overview.sample.alone", values: {} }]
  const reach = { from: FROM, to: TO, names_missing: false, kept: "counts_alone" as const }
  assert.deepEqual(namesNotes(undefined, reach, "24h"), alone)
  assert.deepEqual(listNotes(reach, [hour(2, 0)], "24h"), alone)
  // An hour with questions and no names_since gives reachNone, which names the cause itself.
  assert.deepEqual(namesNotes(busyFrom(0), reach, "24h"), [{ key: "overview.top.reachNone", values: {} }])
  assert.deepEqual(blockedNotes(blockedFrom(0), sampled("counts_alone", undefined), "24h"), [
    { key: "overview.top.blockedNone", values: {} },
  ])
})

test("a range that keeps every query and is not exact still gives the note of exact", () => {
  assert.deepEqual(blockedNotes(blockedFrom(0), sampled("all", at(0)), "24h"), [
    { key: "overview.top.blockedInexact", values: {} },
  ])
})

test("a sampled range with no hours and no names_since gives the note of exact, not an empty list", () => {
  const inexact = [{ key: "overview.top.blockedInexact", values: {} }]
  for (const kept of ["one_in", "mixed"] as const) {
    assert.deepEqual(blockedNotes(undefined, sampled(kept, undefined), "24h"), inexact, kept)
  }
  // With the hours, a range that blocked nothing stays empty.
  assert.deepEqual(blockedNotes(busyFrom(0), sampled("one_in", undefined), "24h"), [])
})

test("counts_alone says nothing where the counts show that nothing was blocked", () => {
  assert.deepEqual(blockedNotes(busyFrom(0), sampled("counts_alone", undefined), "24h"), [])
})
