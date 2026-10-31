// The line under the health line, from GET /api/info: the version, the
// build and the start of the server. The design is in
// docs/02-monitor/02-overview.md, under "What runs".

import type { Info } from "../../lib/api/info.ts"
import { formatHourOfDate } from "../../lib/format.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { HealthProblem } from "./health.ts"

// The short form of a commit, as git prints it.
const SHORT_BUILD = 8

// "Tadoru 0.1.0 (build c1847881), running since 2026-10-24 08:11." A
// server that did not know its commit gives no build. The start comes from
// the uptime and the time of the read, not from started_at: a machine with
// no clock of its own can start at a wrong time, and the uptime counts on a
// clock that a correction does not move.
export function runningPhrase(info: Info, readAt: number): Phrase {
  const since = formatHourOfDate(readAt - info.uptime_seconds * 1000)
  const { version, build } = info
  return build
    ? { key: "overview.runningBuild", values: { version, build: build.slice(0, SHORT_BUILD), since } }
    : { key: "overview.running", values: { version, since } }
}

// The settings of node.toml whose saved change waits for a restart. The
// link opens the page where they are.
export function restartProblem(info: Info | null | undefined): HealthProblem | null {
  const count = info?.waits_for_restart?.length ?? 0
  if (count === 0) return null
  return { key: "overview.health.restart", level: "degraded", values: { count }, href: "/settings/node/" }
}
