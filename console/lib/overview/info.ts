// The line under the health line, from GET /api/info: the version, the
// build and the start of the server. The design is in
// docs/02-monitor/02-overview.md, under "What runs".

import type { Info } from "../api/info.ts"
import { formatHourOfDate } from "../format.ts"
import type { Phrase } from "../phrase.ts"
import type { HealthProblem } from "./health.ts"

// The short form of a commit, as git prints it.
const SHORT_BUILD = 8

// "Tadoru 0.1.0 (build c1847881), running since 2026-10-24 08:11." A
// server that did not know its commit gives no build.
export function runningPhrase(info: Info): Phrase {
  const since = formatHourOfDate(info.started_at * 1000)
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
