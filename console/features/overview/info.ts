// The start of the server in the popup of the status icon, from GET /api/info.
// The version goes to the sidebar (versionPhrase in lib/version.ts).

import type { Info } from "../../lib/api/info.ts"
import { formatHourOfDate } from "../../lib/format.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { HealthProblem } from "./health.ts"

// "Running since 2026-10-24 08:11". The start comes from the uptime and the
// time of the read, not from started_at: a machine with no clock of its own
// can start at a wrong time, and the uptime counts on a clock that a
// correction does not move.
export function runningPhrase(info: Info, readAt: number): Phrase {
  return { key: "overview.running", values: { since: formatHourOfDate(readAt - info.uptime_seconds * 1000) } }
}

// The settings whose saved change waits for a restart: of node.toml, and of
// the retention of server.toml. The link opens the page of the first.
export function restartProblem(info: Info | null | undefined): HealthProblem | null {
  const waits = info?.waits_for_restart ?? []
  const first = waits[0]
  if (first === undefined) return null
  // The server names the settings of node.toml first, then those of the
  // retention of server.toml, so the first name gives the page.
  const href = OF_SERVER_TOML.has(first) ? "/settings/dns/" : "/settings/node/"
  return { key: "overview.health.restart", level: "degraded", values: { count: waits.length }, href }
}

// The settings of server.toml that can wait for a restart: the retention of
// the query log, on the DNS page.
const OF_SERVER_TOML: ReadonlySet<string> = new Set(["retention_days", "retention_mib", "stats_retention_days"])
