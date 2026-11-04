import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { type ListReach, listNotes, namesNotes } from "../../../features/overview/names-reach.ts"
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
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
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

test("both top lists show the notes of listNotes", () => {
  const page = readFileSync(new URL("../../../features/overview/page.tsx", import.meta.url), "utf8")
  assert.match(page, /list="names"[^>]*notes=\{listNotes\(names\.data\?\.read, hoursData\?\.hours, range\)\}/)
  assert.match(page, /list="devices"[^>]*notes=\{listNotes\(devices\.data\?\.read, hoursData\?\.hours, range\)\}/)
  const table = readFileSync(new URL("../../../features/overview/top-table.tsx", import.meta.url), "utf8")
  // Each note is a line of its own under the rows. A list with no row has one note at most, and
  // shows it in place of "No queries in this range".
  assert.match(table, /noteTexts\.map\(\(text\) => \(\s*<p key=\{text\}/)
  assert.match(table, /text: noteTexts\[0\] \?\? t\("overview\.noQueries"\)/)
})

test("each key of the note has a text", () => {
  for (const key of ["overview.top.reachSince", "overview.top.reachNone", "overview.top.reachMissing"]) {
    assert.equal(typeof english(key), "string", key)
  }
})
