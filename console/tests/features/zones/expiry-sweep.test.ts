import assert from "node:assert/strict"
import { test } from "node:test"

import type { ZoneExpiryRow } from "../../../lib/api/zones.ts"
import { resumeLine, sweepLine } from "../../../features/zones/expiry-sweep.ts"
import { english, withZone } from "../../helpers.ts"

// 2026-12-19T12:00:00Z, the time of the read.
const NOW = 1797681600
const HOUR = 3600

const keysOf = (expiry: ZoneExpiryRow) => sweepLine(expiry, NOW)?.phrases.map((phrase) => phrase.key)

test("a zone without record_expiry, and a zone with no expiry time and no block, show no line", () => {
  assert.equal(sweepLine(undefined, NOW), null)
  assert.equal(sweepLine({ next_at: null }, NOW), null)
})

test("a next expiry time still to come shows in gray, in the time of the computer, with no resume", () => {
  withZone("Europe/Berlin", () => {
    assert.deepEqual(sweepLine({ next_at: NOW + HOUR }, NOW), {
      tone: "muted",
      phrases: [{ key: "zones.sweep.next", values: { time: "2026-12-19 14:00" } }],
      resume: false,
    })
  })
})

test("a time that has come with no reason is due, at the time of the read too", () => {
  for (const next of [NOW, NOW - 60]) {
    assert.deepEqual(sweepLine({ next_at: next }, NOW), {
      tone: "muted",
      phrases: [{ key: "zones.sweep.due", values: {} }],
      resume: false,
    })
  }
})

test("a hold of the zone clock and the wait of an outage offer the resume, and the clock gate does not", () => {
  const past = NOW - HOUR
  for (const [blocked, key, resume] of [
    ["clock", "zones.sweep.clock", true],
    ["outage", "zones.sweep.outage", true],
    ["gate", "zones.sweep.gate", false],
  ] as const) {
    const line = sweepLine({ next_at: past, blocked }, NOW)
    assert.deepEqual(line, { tone: "ochre", phrases: [{ key, values: {} }], resume })
  }
})

test("each state that the removals pass over has its words, and a zone listed at its files reads as at its files", () => {
  const expected: Record<string, string> = {
    frozen: "zones.sweep.state.frozen",
    off: "zones.sweep.state.off",
    stopped: "zones.sweep.state.stopped",
    "at-files": "zones.sweep.state.atFiles",
    listed: "zones.sweep.state.atFiles",
    unsettled: "zones.sweep.state.unsettled",
    received: "zones.sweep.state.received",
  }
  for (const [state, key] of Object.entries(expected)) {
    const line = sweepLine({ next_at: NOW - HOUR, blocked: "state", state } as ZoneExpiryRow, NOW)
    assert.equal(line?.tone, "ochre")
    assert.equal(line?.resume, false)
    assert.deepEqual(line?.phrases, [{ key, values: {} }])
  }
  // A state of a newer server shows as it came, and so does a state that the read lacks.
  assert.deepEqual(keysOf({ next_at: NOW - HOUR, blocked: "state", state: "moved" } as unknown as ZoneExpiryRow), [
    "zones.sweep.state.other",
  ])
  assert.deepEqual(sweepLine({ next_at: NOW - HOUR, blocked: "state" }, NOW)?.phrases, [
    { key: "zones.sweep.state.other", values: { state: "" } },
  ])
})

test("a refused or a failed removal is crimson, with the time of the next try where the server gives one", () => {
  withZone("UTC", () => {
    for (const [blocked, key] of [
      ["rule", "zones.sweep.rule"],
      ["cross-file", "zones.sweep.crossFile"],
      ["failed", "zones.sweep.failed"],
    ] as const) {
      assert.deepEqual(sweepLine({ next_at: NOW - HOUR, blocked, retry_at: NOW + HOUR }, NOW), {
        tone: "crimson",
        phrases: [
          { key, values: {} },
          { key: "zones.sweep.retry", values: { time: "2026-12-19 13:00" } },
        ],
        resume: false,
      })
      assert.deepEqual(keysOf({ next_at: NOW - HOUR, blocked }), [key])
    }
  })
})

test("a reason of a newer server shows as it came", () => {
  const line = sweepLine({ next_at: NOW - HOUR, blocked: "tide" } as unknown as ZoneExpiryRow, NOW)
  assert.deepEqual(line, {
    tone: "ochre",
    phrases: [{ key: "zones.sweep.other", values: { reason: "tide" } }],
    resume: false,
  })
})

test("each key that the line of the expiry times gives has a text", () => {
  const rows: ZoneExpiryRow[] = [
    { next_at: NOW + HOUR },
    { next_at: NOW },
    ...(["gate", "clock", "outage", "rule", "cross-file", "failed"] as const).map((blocked) => ({
      next_at: NOW - HOUR,
      blocked,
      retry_at: NOW + HOUR,
    })),
    ...(["frozen", "off", "stopped", "at-files", "listed", "unsettled", "received"] as const).map((state) => ({
      next_at: NOW - HOUR,
      blocked: "state" as const,
      state,
    })),
    { next_at: NOW - HOUR, blocked: "state" },
    { next_at: NOW - HOUR, blocked: "tide" } as unknown as ZoneExpiryRow,
  ]
  for (const row of rows) {
    for (const phrase of sweepLine(row, NOW)?.phrases ?? [])
      assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

test("resumeLine gives the time that the clock took in green, and the problem of a refusal in crimson", () => {
  withZone("UTC", () => {
    const resumed = resumeLine({ ok: true, data: { held_before: false, resumed_at: NOW }, etag: undefined })
    assert.deepEqual(resumed, {
      tone: "pine",
      phrase: { key: "zones.sweep.resumed", values: { time: "2026-12-19 12:00" } },
    })
    assert.equal(typeof english("zones.sweep.resumed"), "string")
  })
  const problem = { type: "/problems/clock-wrong", title: "The wall clock reads earlier than this build", status: 409 }
  assert.deepEqual(resumeLine({ ok: false, problem }), { tone: "crimson", problem })
})
