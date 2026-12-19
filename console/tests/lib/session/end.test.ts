import assert from "node:assert/strict"
import { test } from "node:test"

import { sessionEnd } from "../../../lib/session/end.ts"
import { withZone } from "../../helpers.ts"

// The end is a time of day in the zone of the browser, so each test sets the zone to UTC.
const NOW = Date.UTC(2026, 9, 23, 14, 0)

test("an end on the same day gives the hour and the minute", () => {
  withZone("UTC", () => {
    assert.equal(sessionEnd(Date.UTC(2026, 9, 23, 22, 0) / 1000, NOW), "22:00")
  })
})

test("an end on the next day gives the date too", () => {
  withZone("UTC", () => {
    assert.equal(sessionEnd(Date.UTC(2026, 9, 24, 4, 30) / 1000, NOW), "2026-10-24 04:30")
  })
})
