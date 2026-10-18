// The problems of the health line of the overview (ADR-014). Each part of
// GET /api/health that can fail gives a problem with a key of common.json,
// its values and a link. The component calls `t`, so this file gives no
// words. The rules are in docs/02-monitor/02-overview.md.
import { format } from "date-fns"

import type { Health } from "../api/health.ts"

export type HealthLevel = "failing" | "degraded" | "normal"

export type HealthProblem = {
  key: string
  level: Exclude<HealthLevel, "normal">
  values: Record<string, string | number>
  href?: string
}

type Certificate = NonNullable<Health["certificates"]>[number]

const DAY_MS = 86_400_000

// The states of a certificate that the console has words for. An expired
// certificate is failing. The others still serve, so they are degraded.
const CERTIFICATE_STATES = new Set(["expired", "expires_soon", "reload_failed", "renewal_failing", "waiting_for_acme"])

// `now` is the clock of the browser in epoch milliseconds. It gives the end
// time of a timed disable of blocking and the days left of a certificate.
export function healthProblems(health: Health, now: number): HealthProblem[] {
  const problems: HealthProblem[] = []
  const { blocking, blocking_disabled: disabled, dnssec, clock, discovery, last_failure: lastFailure } = health

  if (blocking && !blocking.ok) {
    problems.push({
      key: "overview.health.blocklists",
      level: "failing",
      values: { failing: blocking.sources - blocking.serving, total: blocking.sources },
      href: "/blocklists/",
    })
  }
  // The page that turns blocking on again comes in phase 03, so no link yet.
  if (disabled && disabled.state === "off") {
    const seconds = disabled.remaining_seconds
    problems.push(
      typeof seconds === "number"
        ? {
            key: "overview.health.blockingTill",
            level: "degraded",
            values: { time: format(now + seconds * 1000, "HH:mm") },
          }
        : { key: "overview.health.blockingOff", level: "degraded", values: {} },
    )
  }
  for (const certificate of health.certificates ?? []) {
    if (!certificate.ok) problems.push(certificateProblem(certificate, now))
  }
  if (dnssec && !dnssec.ok) {
    problems.push({ key: "overview.health.dnssec", level: "failing", values: {}, href: "/settings/dns/" })
  }
  // `unconfirmed` is normal at start, so only `wrong` is a problem.
  if (clock?.state === "wrong") {
    problems.push({ key: "overview.health.clock", level: "failing", values: {} })
  }
  if (discovery && !discovery.ok) {
    problems.push({ key: "overview.health.discovery", level: "degraded", values: {}, href: "/settings/node/" })
  }
  for (const zone of health.zones ?? []) {
    problems.push({ key: "overview.health.zone", level: "degraded", values: { zone: zone.zone, reason: zone.reason } })
  }
  // A later change that works clears a refusal, so only a refusal above the
  // running revision is a problem.
  if (lastFailure && lastFailure.revision > health.revision) {
    problems.push({ key: "overview.health.refused", level: "degraded", values: {}, href: "/settings/history/" })
  }
  return problems
}

// The worst level of the problems. The health line takes its color.
export function healthLevel(problems: readonly HealthProblem[]): HealthLevel {
  if (problems.some((problem) => problem.level === "failing")) return "failing"
  return problems.length > 0 ? "degraded" : "normal"
}

// The key names the state. `count` is the whole days left, and is absent
// while no certificate serves.
function certificateProblem(certificate: Certificate, now: number): HealthProblem {
  const known = CERTIFICATE_STATES.has(certificate.state)
  const values: Record<string, string | number> = { file: certificate.file }
  if (!known) values.state = certificate.state
  else if (typeof certificate.expires_at === "number") {
    values.count = Math.max(0, Math.floor((certificate.expires_at * 1000 - now) / DAY_MS))
  }
  return {
    key: `overview.health.certificate.${known ? certificate.state : "other"}`,
    level: certificate.state === "expired" ? "failing" : "degraded",
    values,
    href: "/settings/node/",
  }
}
