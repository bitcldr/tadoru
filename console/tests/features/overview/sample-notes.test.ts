import assert from "node:assert/strict"
import { test } from "node:test"

import { aloneNote, isSampledHour, sampleNote } from "../../../features/overview/sample-notes.ts"
import { english } from "../../helpers.ts"

test("a list that keeps every query has no note of a sample", () => {
  assert.equal(sampleNote({ kept: "all" }), null)
  assert.equal(sampleNote({}), null)
  assert.equal(aloneNote({ kept: "all" }), null)
})

test("one_in names N, and the words give it with a separator", () => {
  const note = sampleNote({ kept: "one_in", one_in: 1000 })
  assert.deepEqual(note, { key: "overview.sample.one", values: { n: 1000 } })
  assert.match(String(english("overview.sample.one")), /one query in \{\{n, number\}\} as a row/)
  assert.match(String(english("overview.sample.one")), /each kept query stands for \{\{n, number\}\} queries/)
})

test("mixed names no N", () => {
  assert.deepEqual(sampleNote({ kept: "mixed" }), { key: "overview.sample.mixed", values: {} })
  assert.match(
    String(english("overview.sample.mixed")),
    /an older Tadoru release did not record how its rows were kept/,
  )
})

test("one_in with no N falls back to a line with no cause", () => {
  assert.deepEqual(sampleNote({ kept: "one_in" }), { key: "overview.sample.unknown", values: {} })
  assert.equal(english("overview.sample.unknown"), "These figures are estimates. The counts of the page stay exact.")
})

test("counts_alone gives the note of loss and no estimate", () => {
  assert.equal(sampleNote({ kept: "counts_alone" }), null)
  assert.deepEqual(aloneNote({ kept: "counts_alone" }), { key: "overview.sample.alone", values: {} })
})

test("an hour is sampled where it has a count and its rows were not all of its queries", () => {
  assert.equal(isSampledHour("one_in", 3), true)
  assert.equal(isSampledHour("mixed", 3), true)
  assert.equal(isSampledHour("counts_alone", 3), true)
  assert.equal(isSampledHour("all", 3), false)
  assert.equal(isSampledHour("one_in", null), false)
  assert.equal(isSampledHour(undefined, 3), false)
})
