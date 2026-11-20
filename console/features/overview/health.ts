// The problems of the status icon of the overview (ADR-014, ADR-056). Each part of
// GET /api/health that can fail gives a problem with a key of common.json,
// its values and a link. The component calls `t`, so this file gives no
// words. The rules are in docs/02-monitor/02-overview.md.
import { isSameDay } from "date-fns"

import type { Health } from "../../lib/api/health.ts"
import type { Info } from "../../lib/api/info.ts"
import { type Switch, switchAt, switchOf } from "../../lib/blocking/switch.ts"
import { formatHour, formatHourOfDate } from "../../lib/format.ts"
import { DAY_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { restartProblem } from "./info.ts"

export type HealthLevel = "failing" | "degraded" | "normal"

// `detail` holds words of the server, such as why a certificate failed. The
// popup shows them as they come, under the words of the console. `help` is
// the line of help where it depends on more than the key, such as the state
// of a zone (decision 241). `setting` is the key of ?setting= of the link,
// so the settings page opens at that setting (ADR-064).
export type HealthProblem = Phrase & {
  level: Exclude<HealthLevel, "normal">
  detail?: string
  href?: HealthPage
  setting?: string
  help?: Phrase
}

// The pages that a problem of the status icon links to.
export type HealthPage =
  "/blocklists/" | "/settings/blocking/" | "/settings/dns/" | "/settings/node/" | "/settings/history/"

type Certificate = NonNullable<Health["certificates"]>[number]

type Secret = NonNullable<Health["secrets"]>[number]

// The line of help of each reason why a secret of the node does not read,
// in the groups of the table of the troubleshooting page of the server: what
// to change is the same in a group. A file and a directory of the wrong kind
// differ, because a removal of a directory clears every secret of the node.
// A reason of a newer server gets `other`.
const SECRET_HELP = {
  link: "kind",
  not_a_file: "kind",
  wrong_owner: "owner",
  wrong_mode: "mode",
  empty: "value",
  too_large: "value",
  not_utf8: "value",
  bad_character: "value",
  unread: "unread",
  directory_link: "directory_kind",
  directory_not_a_directory: "directory_kind",
  directory_wrong_owner: "owner",
  directory_wrong_mode: "mode",
  directory_unread: "unread",
  unsettled: "unsettled",
} satisfies Record<Secret["reason"], string>

// The states of a certificate that the console has words for. An expired
// certificate is failing. The others are degraded: an older certificate can
// still serve, or the server waits for its first one, from ACME or from a
// PKCS #12 file (the leads agreed the level of waiting_for_files). Each state
// of the server but `ok` has an entry, so a new state fails the type check
// until it has its words. A state of a newer server gets `other`.
const CERTIFICATE_STATES = {
  expired: true,
  expires_soon: true,
  reload_failed: true,
  renewal_failing: true,
  waiting_for_acme: true,
  waiting_for_files: true,
} satisfies Record<Exclude<Certificate["state"], "ok">, true>

// The file by which the health names the certificate that the server makes itself with
// tls_self_signed (server 11.07 task 18). Its end and its renewal have causes of their own, such
// as a busy store or a clock that the server does not trust yet, so these three states give a help
// of their own for it. Its other states keep the help of their key.
const SELF_SIGNED_FILE = "pki/self-signed/current"
const SELF_SIGNED_STATES = new Set<string>(["expired", "expires_soon", "renewal_failing"])

// The states of a zone that takes no update, each with its line of help: a
// zone turned off answers no name, a stopped zone answers SERVFAIL, and the
// others answer from their files or as before. A newer state gets `other`.
const ZONE_STATES = new Set(["off", "stopped", "at_files", "unsettled", "frozen"])

// `now` is the clock of the browser in epoch milliseconds. It gives the end
// time of a timed disable of blocking and the days left of a certificate.
// `current` is the state of the switch that lineProblems works out, or null
// when nothing says that blocking is off. The problem of blocking comes from
// it, and `blocking_disabled` is not used here.
export function healthProblems(health: Health, now: number, current: Switch | null): HealthProblem[] {
  const problems: HealthProblem[] = []
  const { blocking, dnssec, clock, discovery, last_failure: lastFailure } = health

  if (blocking && !blocking.ok) {
    problems.push({
      key: "overview.health.blocklists",
      level: "failing",
      values: { failing: blocking.sources - blocking.serving, total: blocking.sources },
      href: "/blocklists/",
    })
  }
  // The switch is in the top bar of the same page, so it gets no link
  // (ADR-020.5). The setting of blocking.toml links to its field.
  if (current) {
    const problem = blockingProblem(switchAt(current, now), now)
    if (problem) problems.push(problem)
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
    const state = ZONE_STATES.has(zone.state) ? zone.state : "other"
    problems.push({
      key: "overview.health.zone",
      level: "degraded",
      values: { zone: zone.zone, reason: zone.reason },
      help: { key: `overview.health.help.zone.${state}`, values: {} },
    })
  }
  for (const secret of health.secrets ?? []) problems.push(secretProblem(secret))
  // A later change that works clears a refusal, so only a refusal above the
  // running revision is a problem.
  if (lastFailure && lastFailure.revision > health.revision) {
    problems.push({ key: "overview.health.refused", level: "degraded", values: {}, href: "/settings/history/" })
  }
  return problems
}

// A health answer with the time of its read, in epoch milliseconds. The
// overview keeps it, and builds the problems at each render.
// `info` is the answer of GET /api/info, absent or null where it failed: a
// server that waits for a restart gives one more problem.
export type HealthRead = { health: Health; readAt: number; info?: Info | null }

// The problems of the status icon at a render. `clock` is the time of the
// browser at the render. The later of the clock and the read is the time of
// the problems, because the clock does not tick while no timed off runs.
// `current` is the Switch of the provider, or null before its first read.
// So a change of the switch in the top bar shows at once (ADR-020).
// With no Switch, the end of a timed off in `blocking_disabled` counts from
// the time of the read, so the problem goes at its end.
export function lineProblems(read: HealthRead, clock: number, current: Switch | null): HealthProblem[] {
  const problems = healthProblems(read.health, Math.max(clock, read.readAt), knownSwitch(read, current))
  const restart = restartProblem(read.info)
  return restart ? [...problems, restart] : problems
}

// True while the popup shows a timed off, so the clock has to tick for the
// problem to go at its end. The Switch of the provider comes first, and
// `blocking_disabled` of the read stands in while the provider has none.
export function needsClock(read: HealthRead | null, current: Switch | null): boolean {
  const known = read ? knownSwitch(read, current) : current
  return known?.kind === "off" && known.until !== null
}

// The Switch of the provider, or else the one that `blocking_disabled` of the
// read gives, with its end counted from the time of the read.
function knownSwitch(read: HealthRead, current: Switch | null): Switch | null {
  const disabled = read.health.blocking_disabled
  return current ?? (disabled ? switchOf(disabled, read.readAt) : null)
}

// The second line of a problem, in the muted color under it: what the problem
// means for the devices of the network and what to do, with an example where
// it helps (decision 241). Each problem has one, by its key, with its values,
// or the `help` of the problem where it has its own.
export function problemHelp(problem: HealthProblem): Phrase {
  return (
    problem.help ?? { key: problem.key.replace(/^overview\.health\./, "overview.health.help."), values: problem.values }
  )
}

// The worst level of the problems. The status icon takes its color and shape.
export function healthLevel(problems: readonly HealthProblem[]): HealthLevel {
  if (problems.some((problem) => problem.level === "failing")) return "failing"
  return problems.length > 0 ? "degraded" : "normal"
}

// `on` is no problem. `off` gives its end time, if it has one. The time has
// the date too when the disable ends on another day. A state that the console
// does not know is degraded and named, because blocking may not work. The
// setting off of blocking.toml is one problem, whatever the switch says,
// because the switch of the top bar cannot turn blocking on then.
function blockingProblem(current: Switch, now: number): HealthProblem | null {
  if (current.kind === "setting-off") {
    return {
      key: "overview.health.blockingSetting",
      level: "degraded",
      values: {},
      href: "/settings/blocking/",
      setting: "enabled",
    }
  }
  if (current.kind === "on") return null
  if (current.kind === "other") {
    return { key: "overview.health.blockingState", level: "degraded", values: { state: current.state } }
  }
  const end = current.until
  if (end === null) return { key: "overview.health.blockingOff", level: "degraded", values: {} }
  const time = isSameDay(end, now) ? formatHour(end) : formatHourOfDate(end)
  return { key: "overview.health.blockingTill", level: "degraded", values: { time } }
}

// The key names the state. `count` is the whole days left, and is absent
// while no certificate serves.
function certificateProblem(certificate: Certificate, now: number): HealthProblem {
  const known = Object.hasOwn(CERTIFICATE_STATES, certificate.state)
  const values: Record<string, string | number> = { file: certificate.file }
  if (!known) values.state = certificate.state
  else if (typeof certificate.expires_at === "number") {
    values.count = Math.max(0, Math.floor((certificate.expires_at * 1000 - now) / DAY_MS))
  }
  const selfSigned = certificate.file === SELF_SIGNED_FILE && SELF_SIGNED_STATES.has(certificate.state)
  return {
    key: `overview.health.certificate.${known ? certificate.state : "other"}`,
    level: certificate.state === "expired" ? "failing" : "degraded",
    values,
    ...(certificate.problem ? { detail: certificate.problem } : {}),
    href: "/settings/node/",
    ...(selfSigned
      ? { help: { key: `overview.health.help.certificate.selfSigned.${certificate.state}`, values: {} } }
      : {}),
  }
}

// A secret of the node that does not read. The server still runs, so it is
// degraded. The link opens its row on the This node page, where an admin
// writes it again (docs/07-parity/01-new-settings.md, "The secret"). The
// server sends the name and the reason, never the value.
function secretProblem(secret: Secret): HealthProblem {
  const known = Object.hasOwn(SECRET_HELP, secret.reason)
  return {
    key: `overview.health.secret.${known ? secret.reason : "other"}`,
    level: "degraded",
    values: known ? { name: secret.name } : { name: secret.name, reason: secret.reason },
    help: { key: `overview.health.help.secret.${known ? SECRET_HELP[secret.reason] : "other"}`, values: {} },
    href: "/settings/node/",
    setting: secret.name,
  }
}

// The words that sum up the problems: the title of the popup of the status
// icon, and a part of the name of the icon. A degraded state counts all the
// problems, and a failing state counts the parts that fail.
export function healthSummary(problems: readonly HealthProblem[]): Phrase {
  const level = healthLevel(problems)
  if (level === "normal") return { key: "overview.health.normal", values: {} }
  const count = level === "failing" ? problems.filter((problem) => problem.level === "failing").length : problems.length
  return { key: `overview.health.${level}`, values: { count } }
}
