import { readFileSync } from "node:fs"
// Holds the words of the overview to the table "Words on the screen" of
// docs/02-monitor/02-overview.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import { healthProblems, lineProblems } from "../../../features/overview/health.ts"
import { SERIES } from "../../../features/overview/series.ts"
import { english, laterWord, wordsTable } from "../../helpers.ts"

type CertificateState = NonNullable<Health["certificates"]>[number]["state"]
type BlockingState = NonNullable<Health["blocking_disabled"]>["state"]

const FEATURE = "docs/02-monitor/02-overview.md"

// The parts of the page that are built: the range control, the status icon,
// the cards, the chart, the top lists, the donuts, the waiting panels and the
// line of a panel with no queries.
const BUILT = [
  "overview.range.",
  "overview.health.",
  "overview.running",
  "overview.cards.",
  "overview.chart.",
  "overview.series.",
  "overview.meaning.",
  "overview.top.",
  "overview.donut.",
  "overview.typeParts.",
  "overview.transportParts.",
  "overview.parts.",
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
  const states: CertificateState[] = [
    "expired",
    "expires_soon",
    "reload_failed",
    "renewal_failing",
    "waiting_for_acme",
    laterWord("revoked"),
  ]
  const certificates = states.map((state) => ({ file: "certs/dot.pem", ok: false, state, expires_at: 2_000_000_000 }))
  const sick: Health = {
    live: true,
    revision: 1,
    listen: [],
    upstreams: 1,
    query_log: "ready",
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
    ...(["off", laterWord<BlockingState>("paused")] as const).flatMap((state) =>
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

// The labels of the cards (01-shell.md, the labels of the values): each key is in
// the source and in the words table.
test("the labels of the values use keys of the table", () => {
  const source = ["features/overview/cards.tsx"]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const table = new Set(wordsTable(FEATURE).map(([key]) => key))
  for (const key of [
    "overview.cards.share",
    "overview.cards.latestHour",
    "overview.cards.worstP95",
    "overview.cards.p50Info",
    "overview.cards.p95Info",
    "overview.cards.p99Info",
  ]) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})

// The three percentiles share the latest hour. The highest hourly p95 keeps
// its own time, so the card does not imply a percentile for the whole range.
test("the response time card names the latest hour and the worst hour", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(source, /t\("overview\.cards\.latestHour", \{ time: times\.newest \}\)/)
  assert.match(source, /t\("overview\.cards\.worstP95", \{ time: times\.worst, duration:/)
})

// The latest hour is the hour of all three figures, so its line sits under
// them, in the row of the notes. Above them, it pushed the figures of this
// card under the figures of the other two (the maintainer, 2026-11-04).
test("the response time card names the latest hour under its three figures", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  const p99 = source.indexOf("microseconds={slowest.p99}")
  const latest = source.indexOf('"overview.cards.latestHour"')
  assert.ok(p99 > 0, "the card draws no p99")
  assert.ok(latest > p99, "the latest hour comes before the figures")
})

// Side by side, the cards share the rows of the title, the labels, the
// figures, the notes and the link, so the figures of all three share a line.
test("the three cards share the five rows of the grid", () => {
  const source = readFileSync(new URL("../../../features/overview/cards.tsx", import.meta.url), "utf8")
  assert.match(source, /xl:grid-rows-\[auto_auto_auto_1fr_auto\]/)
  assert.match(source, /xl:row-span-5 xl:grid xl:grid-rows-subgrid/)
  assert.equal(source.match(/<Card\n/g)?.length, 3)
})
