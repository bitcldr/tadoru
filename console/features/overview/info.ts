// The start of the server in the popup of the status icon, from GET
// /api/info. The design is in docs/02-monitor/02-overview.md, under "What
// runs". The version goes to the sidebar (versionPhrase in lib/version.ts).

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

// The settings of node.toml whose saved change waits for a restart. The
// link opens the page where they are.
export function restartProblem(info: Info | null | undefined): HealthProblem | null {
  const count = info?.waits_for_restart?.length ?? 0
  if (count === 0) return null
  return { key: "overview.health.restart", level: "degraded", values: { count }, href: "/settings/node/" }
}
