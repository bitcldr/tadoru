import assert from "node:assert/strict"
import { test } from "node:test"

import { upstreamsPanel, type UpstreamsView, upstreamsView } from "../../../features/overview/upstream-rows.ts"
import type { Attempts, UpstreamRow, Upstreams } from "../../../lib/api/stats.ts"
import { english, laterWord } from "../../helpers.ts"

const MINUTE = 60_000
const NOW = Date.UTC(2026, 11, 24, 15, 0, 30)
// The oldest 5 minutes of a server that ran for longer than the hour.
const FULL = NOW - 62 * MINUTE

const attempts = (since: number, more: Partial<Attempts> = {}): Attempts => ({
  since,
  asked: 812,
  answered: 805,
  failed: 7,
  dropped: 0,
  p50: { from_us: 13_300, to_us: 17_800 },
  p95: { from_us: 42_200, to_us: 56_200 },
  ...more,
})

const row = (more: Partial<UpstreamRow> = {}): UpstreamRow => ({
  ...attempts(FULL),
  route: "ordinary",
  upstream: "192.0.2.1:853",
  protocol: "tls",
  state: "in-use",
  ...more,
})

const report = (upstreams: UpstreamRow[], walk?: Attempts): Upstreams => ({ window_seconds: 3600, upstreams, walk })

test("each upstream is a row in the order of the settings, also where the settings list it twice", () => {
  const { rows, shows } = upstreamsView(report([row({ upstream: "192.0.2.9:53" }), row(), row()]), NOW)
  assert.deepEqual(
    rows.map((each) => each.server),
    ["192.0.2.9:53", "192.0.2.1:853", "192.0.2.1:853"],
  )
  assert.equal(new Set(rows.map((each) => each.id)).size, 3)
  assert.deepEqual(shows, { names: false, upstreams: true, dropped: false, since: false })
})

test("a forward gives its suffix, and shows the column of the names", () => {
  const { rows, shows } = upstreamsView(report([row(), row({ route: "lab.example." })]), NOW)
  assert.deepEqual(
    rows.map((each) => each.names),
    [null, "lab.example."],
  )
  assert.equal(shows.names, true)
})

test("each state has its word and its tip, and only a silent or a resting upstream takes ochre", () => {
  const states = ["in-use", "suspect", "resting"] as const
  const found = upstreamsView(report(states.map((state) => row({ state }))), NOW).rows.map((each) => each.state)
  assert.deepEqual(
    found.map((state) => [typeof state?.word === "object" && english(state.word.key), state?.ochre]),
    [
      ["In use", false],
      ["Suspect", true],
      ["Resting", true],
    ],
  )
  assert.deepEqual(
    found.map((state) => state?.info.key),
    ["overview.upstreams.inUseInfo", "overview.upstreams.suspectInfo", "overview.upstreams.restingInfo"],
  )
})

test("each transport has its word and its tip", () => {
  const protocols = ["udp", "tcp", "tls", "https", "h3", "quic"] as const
  const found = upstreamsView(report(protocols.map((protocol) => row({ protocol }))), NOW).rows
  assert.deepEqual(
    found.map(({ transport }) => typeof transport?.word === "object" && english(transport.word.key)),
    ["UDP", "TCP", "DoT", "DoH", "DoH3", "DoQ"],
  )
  assert.deepEqual(
    found.map(({ transport }) => transport?.info.key),
    protocols.map((protocol) => `overview.transportParts.${protocol}.meaning`),
  )
  for (const { transport } of found) assert.equal(typeof english(transport?.info.key ?? ""), "string")
})

test("a state and a transport of a newer server show as they came, with the tip of an unknown word", () => {
  const later = row({ state: laterWord("draining"), protocol: laterWord("masque") })
  const found = upstreamsView(report([later]), NOW).rows[0]
  assert.equal(found?.state?.word, "draining")
  assert.equal(found?.state?.ochre, false)
  assert.equal(found?.transport?.word, "masque")
  assert.equal(found?.state?.info.key, "overview.upstreams.otherStateInfo")
  assert.equal(found?.transport?.info.key, "overview.transportParts.other.meaning")
})

test("the walk is the last row, with no server, no transport and no state", () => {
  const walk = attempts(FULL, { asked: 3 })
  const { rows, shows } = upstreamsView(report([row({ route: "lab.example." })], walk), NOW)
  assert.deepEqual(rows[1], { id: "walk", server: null, names: null, transport: null, state: null, attempts: walk })
  assert.equal(shows.upstreams, true)
})

test("a walk alone shows no column of the transport and the state", () => {
  const { rows, shows } = upstreamsView(report([], attempts(FULL)), NOW)
  assert.equal(rows.length, 1)
  assert.equal(shows.upstreams, false)
})

test("a server that asks no other has no row, with the walk absent or null", () => {
  for (const walk of [undefined, null]) {
    const view = upstreamsView({ ...report([]), walk }, NOW)
    assert.deepEqual(view, {
      rows: [],
      covers: null,
      shows: { names: false, upstreams: false, dropped: false, since: false },
    })
  }
})

test("one dropped attempt in any row shows the column of the dropped attempts", () => {
  assert.equal(upstreamsView(report([row(), row({ dropped: 1 })]), NOW).shows.dropped, true)
  assert.equal(upstreamsView(report([row()], attempts(FULL, { dropped: 1 })), NOW).shows.dropped, true)
})

// Where the counts start. Each case gives the starts of two upstreams and of the walk.
const STARTED = NOW - 20 * MINUTE
const TURN = Date.UTC(2026, 11, 24, 14, 6, 0)
const CASES: [string, number[], { covers: UpstreamsView["covers"]; column: boolean }][] = [
  ["a server that ran for the hour", [FULL, FULL + 90_000, FULL], { covers: "hour", column: false }],
  ["a start exactly an hour ago", [NOW - 60 * MINUTE, FULL, FULL], { covers: "hour", column: false }],
  // The clock of the browser is 90 seconds behind the one of the server.
  ["a full hour on a clock that is behind", Array(3).fill(NOW - 58.5 * MINUTE), { covers: "hour", column: false }],
  ["a start 2 minutes under the hour", Array(3).fill(NOW - 58 * MINUTE), { covers: "hour", column: false }],
  [
    "a start a moment later than that",
    Array(3).fill(NOW - 58 * MINUTE + 1),
    { covers: { since: NOW - 58 * MINUTE + 1 }, column: false },
  ],
  ["a restart", [STARTED + 40, STARTED, STARTED + 90], { covers: { since: STARTED }, column: false }],
  ["a restart at the turn of a minute", [TURN + 10, TURN - 10, TURN], { covers: { since: TURN - 10 }, column: false }],
  ["starts a minute apart", [STARTED, STARTED + MINUTE, STARTED], { covers: null, column: true }],
  ["an upstream that a reload added", [FULL, STARTED, FULL], { covers: "hour", column: true }],
  ["a restart, and an upstream added after it", [STARTED, NOW - 5 * MINUTE, STARTED], { covers: null, column: true }],
]

for (const [name, [first = 0, second = 0, third = 0], expected] of CASES) {
  test(`the start of the counts, for ${name}`, () => {
    const view = upstreamsView(report([row({ since: first }), row({ since: second })], attempts(third)), NOW)
    assert.deepEqual({ covers: view.covers, column: view.shows.since }, expected)
  })
}

test("the panel has no view before the first read, and keeps the last one after a failed read", () => {
  const problem = { type: "about:blank", title: "Busy", status: 503 }
  assert.deepEqual(upstreamsPanel({ data: null, problem }, 0), { data: null, problem })
  const kept = upstreamsPanel({ data: report([row()]), problem }, NOW)
  assert.equal(kept.data?.rows.length, 1)
  assert.equal(kept.problem, problem)
})
