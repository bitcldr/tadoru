// Holds the words of the overview to the table "Words on the screen" of
// docs/02-monitor/02-overview.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import { healthProblems, lineProblems } from "../../../features/overview/health.ts"
import { SERIES } from "../../../features/overview/series.ts"
import { english, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/02-monitor/02-overview.md"

// The parts of the page that are built: the range control, the health line,
// the cards, the chart, the top lists, the donuts, the waiting panels and the
// line of a panel with no queries.
const BUILT = [
  "overview.range.",
  "overview.health.",
  "overview.cards.",
  "overview.chart.",
  "overview.series.",
  "overview.meaning.",
  "overview.top.",
  "overview.donut.",
  "overview.devices",
  "overview.qtypes",
  "overview.transports",
  "overview.waiting",
  "overview.noQueries",
]

test("each key of the built parts has the text of the table", () => {
  const rows = wordsTable(FEATURE).filter(([key]) => BUILT.some((prefix) => key.startsWith(prefix)))
  assert.ok(rows.length >= 40, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key that the helpers give has a text", () => {
  const certificates = [
    "expired",
    "expires_soon",
    "reload_failed",
    "renewal_failing",
    "waiting_for_acme",
    "revoked",
  ].map((state) => ({ file: "certs/dot.pem", ok: false, state, expires_at: 2_000_000_000 }))
  const sick: Health = {
    live: true,
    revision: 1,
    listen: [],
    upstreams: 1,
    blocking: { ok: false, serving: 0, sources: 1 },
    certificates,
    clock: { state: "wrong", floor: 0, grace: false, graced: 0, now: 0, refused: 0, witnessed: true },
    discovery: { ok: false, local_answer: [], name: "dns.example", sets: [] },
    dnssec: { ok: false },
    last_failure: { revision: 2 } as Health["last_failure"],
    zones: [{ zone: "example.com.", reason: "no key" }] as Health["zones"],
  }
  const keys = [
    ...healthProblems(sick, 0, null).map((problem) => problem.key),
    ...["off", "paused"].flatMap((state) =>
      [3600, null].flatMap((remaining_seconds) =>
        lineProblems({ health: { ...sick, blocking_disabled: { state, remaining_seconds } }, readAt: 0 }, 0, null).map(
          (problem) => problem.key,
        ),
      ),
    ),
    ...SERIES.flatMap((series) => [series.label, series.meaning]),
  ]
  assert.ok(keys.length > 15, `only ${keys.length} keys`)
  for (const key of new Set(keys)) {
    assert.equal(typeof english(key), "string", key)
  }
})
