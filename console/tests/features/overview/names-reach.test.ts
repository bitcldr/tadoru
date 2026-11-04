import assert from "node:assert/strict"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import { namesNote } from "../../../features/overview/names-reach.ts"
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
  assert.equal(namesNote(hours, { from: FROM, to: TO, names_since: at(7) }, "24h"), null)
})

test("a list that the size bound cut gives the hour where it starts", () => {
  withZone("UTC", () => {
    const hours = busyFrom(0)
    const reach = { from: FROM, to: TO, names_since: at(10) }
    assert.deepEqual(namesNote(hours, reach, "24h"), { key: "overview.top.reachSince", values: { time: "10:00" } })
    assert.deepEqual(namesNote(hours, reach, "7d"), {
      key: "overview.top.reachSince",
      values: { time: "2026-10-18 10:00" },
    })
  })
})

test("hours counted with store_names off before names_since give the note", () => {
  withZone("UTC", () => {
    // The first six hours have questions and no list of names.
    const note = namesNote(busyFrom(0), { from: FROM, to: TO, names_since: at(6) }, "24h")
    assert.deepEqual(note, { key: "overview.top.reachSince", values: { time: "06:00" } })
  })
})

test("hours with store_names off after names_since give no note, because the list cannot tell", () => {
  // Hours 10 to 12 have questions and no list. names_since is the first hour, and the answer of
  // GET /api/stats/top has no field that names a later hour with no list.
  assert.equal(namesNote(busyFrom(0), { from: FROM, to: TO, names_since: at(0) }, "24h"), null)
})

test("a range with questions and no names_since says that the list holds none of them", () => {
  assert.deepEqual(namesNote(busyFrom(20), { from: FROM, to: TO }, "24h"), {
    key: "overview.top.reachNone",
    values: {},
  })
})

test("a range with no questions and no names_since gives no note", () => {
  assert.equal(namesNote([], { from: FROM, to: TO }, "24h"), null)
  assert.equal(namesNote([hour(4, 0)], { from: FROM, to: TO }, "24h"), null)
})

test("an hour outside the range of the list read does not count", () => {
  // The hours were read one hour before the list, so they hold the hour before its range.
  const hours = [{ ...hour(0, 40), hour: FROM - HOUR_MS }, ...busyFrom(0)]
  assert.equal(namesNote(hours, { from: FROM, to: TO, names_since: at(0) }, "24h"), null)
  // A newer hour than the list read, with questions, does not count either.
  const later = [...busyFrom(5), hour(24, 40)]
  assert.equal(namesNote(later, { from: FROM, to: TO, names_since: at(5) }, "24h"), null)
  assert.equal(namesNote([hour(24, 40)], { from: FROM, to: TO }, "24h"), null)
})

test("each key of the note has a text", () => {
  for (const key of ["overview.top.reachSince", "overview.top.reachNone"]) {
    assert.equal(typeof english(key), "string", key)
  }
})
