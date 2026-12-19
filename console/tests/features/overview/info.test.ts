import assert from "node:assert/strict"
import { test } from "node:test"

import type { Health } from "../../../lib/api/health.ts"
import type { Info } from "../../../lib/api/info.ts"
import { lineProblems } from "../../../features/overview/health.ts"
import { restartProblem, runningPhrase } from "../../../features/overview/info.ts"
import { withZone } from "../../helpers.ts"

// 2026-10-24 08:12:00 UTC, one minute after the start. A test that reads the
// start sets the zone to UTC itself.
const READ_AT = 1792829520000

// started_at says 1970, as on a machine whose clock was wrong at the start.
const INFO: Info = { version: "0.1.0", contract: "2", started_at: 0, uptime_seconds: 60 }

test("runningPhrase gives the start from the uptime, not from started_at", () => {
  withZone("UTC", () => {
    assert.deepEqual(runningPhrase(INFO, READ_AT), {
      key: "overview.running",
      values: { since: "2026-10-24 08:11" },
    })
  })
})

// The version and the build moved to the sidebar (versionPhrase in
// lib/version.ts), so the popup of the status icon gives the start alone.
test("runningPhrase leaves the version and the build to the sidebar", () => {
  const info = { ...INFO, build: "c1847881d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7" }
  withZone("UTC", () => {
    assert.deepEqual(runningPhrase(info, READ_AT), { key: "overview.running", values: { since: "2026-10-24 08:11" } })
  })
})

test("restartProblem counts the settings that wait, and links to This node", () => {
  assert.deepEqual(restartProblem({ ...INFO, waits_for_restart: ["udp_workers", "metrics_listen"] }), {
    key: "overview.health.restart",
    level: "degraded",
    values: { count: 2 },
    href: "/settings/node/",
  })
})

test("restartProblem links to the DNS page where every setting that waits is of server.toml", () => {
  assert.deepEqual(restartProblem({ ...INFO, waits_for_restart: ["retention_days"] }), {
    key: "overview.health.restart",
    level: "degraded",
    values: { count: 1 },
    href: "/settings/dns/",
  })
  // The settings of node.toml come first, and give their page.
  assert.equal(
    restartProblem({ ...INFO, waits_for_restart: ["udp_workers", "retention_mib"] })?.href,
    "/settings/node/",
  )
})

test("restartProblem gives nothing with no setting that waits, and with no info", () => {
  assert.equal(restartProblem(INFO), null)
  assert.equal(restartProblem({ ...INFO, waits_for_restart: [] }), null)
  assert.equal(restartProblem(null), null)
  assert.equal(restartProblem(undefined), null)
})

test("lineProblems puts the restart problem last", () => {
  const health: Health = {
    live: true,
    revision: 7,
    listen: [],
    upstreams: 2,
    query_log: "ready",
    dnssec: { ok: false },
  }
  const read = { health, readAt: 0, info: { ...INFO, waits_for_restart: ["udp_workers"] } }
  const keys = lineProblems(read, 0, null).map((problem) => problem.key)
  assert.deepEqual(keys, ["overview.health.dnssec", "overview.health.restart"])
})
