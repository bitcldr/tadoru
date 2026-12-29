// The problems of the status icon of the overview. Each part of
// GET /api/health that can fail gives a problem with a key of common.json,
// its values and a link. The component calls `t`, so this file gives no
// words.
import { isSameDay } from "date-fns"

import type { Health, SharedSecretName } from "../../lib/api/health.ts"
import type { Info } from "../../lib/api/info.ts"
import type { ZoneRow } from "../../lib/api/zones.ts"
import { SECRETS } from "../../lib/drafts/fields.ts"
import { type Switch, switchAt, switchOf } from "../../lib/blocking/switch.ts"
import { formatHour, formatHourOfDate } from "../../lib/format.ts"
import { heldNames, type HeldName } from "../../lib/held-names.ts"
import { DAY_MS } from "../../lib/hours.ts"
import { canOpen, SECRETS_PATH } from "../../lib/navigation.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Session } from "../../lib/session/store.ts"
import { restartProblem } from "./info.ts"

export type HealthLevel = "failing" | "degraded" | "normal"

// `detail` holds words of the server, such as why a certificate failed. The
// popup shows them as they come, under the words of the console. `help` is
// the line of help where it depends on more than the key, such as the state
// of a zone. `setting` is the key of ?setting= of the link,
// so the settings page opens at that setting. `lists` are the blocklists that
// serve nothing, with why, which `failureLines` gives by the role. They are
// absent while no list has a pass yet.
export type HealthProblem = Phrase & {
  level: Exclude<HealthLevel, "normal">
  detail?: string
  lists?: readonly EmptyList[]
  href?: HealthPage
  setting?: string
  // The tab of the page that the link opens.
  tab?: "revisions" | "tokens"
  // For an account that cannot open `href`: the page that it opens in its place, and its line of help.
  elsewhere?: { href: HealthPage; help: Phrase }
  // The id of the zone of the problem, whose page it links to.
  zone?: string
  help?: Phrase
  // Why, in the words of the console, over the line of help.
  why?: Phrase
  // What to do, in order, where the line of help needs more than one step.
  steps?: readonly Phrase[]
}

// The pages that a problem of the status icon links to.
export type HealthPage =
  | "/blocklists/"
  | "/settings/blocking/"
  | "/settings/dns/"
  | "/settings/node/"
  | "/settings/audit/"
  | "/settings/keys/"
  | "/settings/accounts/"
  | "/settings/secrets/"
  | "/account/"
  | "/zones/"

type Certificate = NonNullable<Health["certificates"]>[number]

// A blocklist that serves nothing, in the order of the server.
type EmptyList = NonNullable<NonNullable<Health["blocking"]>["empty"]>[number]

type Secret = NonNullable<Health["secrets"]>[number]

// The line of help of each reason why a secret of the node does not read,
// in the groups of the table of the troubleshooting page of the server: what
// to change is the same in a group. A file and a directory of the wrong kind
// differ, because a removal of a directory clears every secret of the node.
// A reason of a newer server gets `other`.
const SECRET_HELP = {
  link: "kind",
  hard_link: "hard_link",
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

// The secrets that are the same on every node. Their files are in
// secrets/shared/, and the server takes only printable ASCII in them. The
// health answer gives the name alone, so the console knows the kind by it.
const SHARED_SECRETS = { oidc_client_secret: true } satisfies Record<SharedSecretName, true>

type TsigKeysReason = NonNullable<Health["tsig_keys"]>["reason"]

// The group of the fix of each word why the key file of the shared keys does not read, as the
// Shared keys page groups them: what to do on the host is the same in a group. A word of a newer
// server gets `other`.
const TSIG_KEYS_HELP = {
  wrong_owner: "owner",
  wrong_mode: "owner",
  directory_wrong_owner: "owner",
  directory_wrong_mode: "owner",
  link: "kind",
  not_a_file: "kind",
  directory_link: "kind",
  directory_not_a_directory: "kind",
  too_large: "damaged",
  not_toml: "damaged",
  version: "damaged",
  bad_entry: "damaged",
  duplicate: "damaged",
  too_many: "damaged",
  unread: "unread",
  directory_unread: "unread",
  unsettled: "unsettled",
} satisfies Record<TsigKeysReason, string>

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
// tls_self_signed. Its end and its renewal have causes of their own, such as a busy store or a
// clock that the server does not trust yet, so these three states give a help of their own for it.
// Its other states keep the help of their key.
const SELF_SIGNED_FILE = "pki/self-signed/current"
const SELF_SIGNED_STATES = new Set<string>(["expired", "expires_soon", "renewal_failing"])

type Telemetry = NonNullable<Health["telemetry"]>

type ListenerDevice = NonNullable<Health["listener_devices"]>[number]

// The line of help of each reason why the query log is off, in the groups of what to change:
// the system (memory needs Linux), the tmpfs of the runtime root, the directories, the room of
// the hourly counts, the least memory of a query log in memory, the file telemetry.place, and the
// store or its writer. A reason of a newer server gets `other`.
const OFF_HELP = {
  not_linux: "linux",
  no_store_id: "place",
  place_unread: "place",
  place_unwritten: "place",
  place_unrecorded: "place",
  unfit: "unfit",
  unreachable: "roots",
  not_memory: "memory",
  ramfs: "memory",
  unbounded: "memory",
  one_directory: "roots",
  open_path: "roots",
  directory: "roots",
  store_file: "store",
  no_room: "memory",
  moved: "roots",
  unopenable: "store",
  unmeasured: "store",
  no_thread: "store",
  panicked: "store",
  below_least: "least",
  busy: "store",
} satisfies Record<NonNullable<Telemetry["off"]>["reason"], string>

// The words of the server that the console knows for the other states of the query log. Each has
// its own line and its own line of help. A word of a newer server gets `other`.
const FULL_REASONS = new Set<string>(["allowance", "mount", "sqlite", "checkpoint", "log_room"] satisfies NonNullable<
  Telemetry["full"]
>["reason"][])
const EMPTIED_REASONS = new Set<string>(["room", "marker_unread"] satisfies NonNullable<
  Telemetry["emptied"]
>["reason"][])
const OLD_COPY_STATES = new Set<string>(["unknown", "left", "unread"] satisfies NonNullable<
  Telemetry["old_copy"]
>["state"][])
const STORAGES = new Set<string>(["disk", "memory"] satisfies Telemetry["requested"]["storage"][])

// The states of the sockets of a listener with a device, worst first: a device that is gone or
// was made again leaves its sockets on an index that no device has, so they take no query, and
// the listener fails. A renamed device still takes its queries. A state of a newer server gets
// `other`, which is degraded.
const DEVICE_STATES = ["gone", "made_again", "renamed"] satisfies ListenerDevice["states"][number]["state"][]
const DEVICE_FAILS = new Set<string>(["gone", "made_again"])

// The six lists of node.toml that a listener of listener_devices comes from. Each is a setting of
// This node, so the link opens the list of the listener.
const LISTEN_SETTINGS = new Set<string>([
  "listen",
  "tls_listen",
  "https_listen",
  "http_listen",
  "quic_listen",
  "http3_listen",
] satisfies ListenerDevice["setting"][])

type Exposure = NonNullable<Health["exposure"]>[number]

// The lists of node.toml that can let in the whole internet, each with its line and its line of help.
// Each is a setting of This node. A setting of a newer server gets `other`, with no field to open.
const EXPOSURE_SETTINGS = new Set<string>(["allow_recursion", "rate_bypass"] satisfies Exposure["setting"][])

// The states of a zone that takes no update, each with its line of help: a
// zone turned off answers no name, a stopped zone answers SERVFAIL, and the
// others answer from their files or as before. The states of the copy of a secondary zone and of the
// signing have lines of their own, and a newer state has the line of `zoneOther`.
type ZoneState = NonNullable<Health["zones"]>[number]["state"]
const ZONE_STATES = new Set<string>(["stopped", "at_files", "unsettled", "frozen"] satisfies ZoneState[])

// What the signing of a zone of this server needs. The zone answers as before, and none of these states
// says that it takes no update. A resolver that checks signatures refuses one that ended or that begins
// later than now, so these two fail, as the end of a signature of a copy does.
const SIGNING_STATES = {
  zone_signatures_ended: "failing",
  signatures_from_the_future: "failing",
  renewal_failing: "degraded",
  not_renewed: "degraded",
  expire_too_long: "degraded",
  no_room_for_rollover: "degraded",
  rollover_waits: "degraded",
  key_change_waits: "degraded",
} satisfies Partial<Record<ZoneState, HealthProblem["level"]>>

// Why the change of a key that the parent zone names needs somebody. Each cause has its own way out, so each has
// its own line of help. A cause of a newer server, or none, gets `other`.
type KeyChange = NonNullable<NonNullable<Health["zones"]>[number]["key_change"]>
const KEY_CHANGES = new Set<string>([
  "failing",
  "goal",
  "parent_edit",
  "zone_server",
  "parent_server",
  "waits",
] satisfies KeyChange[])
const signingHelp = ({ state, key_change: cause }: NonNullable<Health["zones"]>[number]): string => {
  if (state !== "key_change_waits") return `zoneSigning.${state}`
  return `keyChange.${cause !== undefined && KEY_CHANGES.has(cause) ? cause : "other"}`
}

const isSigning = (state: string): state is keyof typeof SIGNING_STATES => Object.hasOwn(SIGNING_STATES, state)

// The causes of a stop of the serial witness, the record of the serials that each zone served. Each
// has its own way out on the host, so each has its own line of help, and its steps in the order in
// which the user does them. A restore and a lost record have the same steps, because one `accept`
// takes the zones of both. A cause of a newer server keeps the help of a stopped zone.
type WitnessStop = NonNullable<NonNullable<Health["zones"]>[number]["witness_stop"]>
const AHEAD_STEPS = ["serials", "raise", "accept", "start"]
const WITNESS_STEPS: Record<WitnessStop, readonly string[]> = {
  bound: ["primary", "reset", "thawStopped", "startReset"],
  fenced: AHEAD_STEPS,
  history_lost: AHEAD_STEPS,
  waits: ["thaw", "words"],
  freeze_uncertain: ["journal", "edit", "settle", "start"],
  behind: ["moveSerial", "resetCopy"],
}

// `now` is the clock of the browser in epoch milliseconds. It gives the end
// time of a timed disable of blocking and the days left of a certificate.
// `current` is the state of the switch that lineProblems works out, or null
// when nothing says that blocking is off. The problem of blocking comes from
// it, and `blocking_disabled` is not used here.
// `zones` is the list of the zones, or null where it did not read. It says whether a zone that is turned
// off has a name that gives no answer.
export function healthProblems(
  health: Health,
  now: number,
  current: Switch | null,
  zones: readonly ZoneRow[] | null = null,
): HealthProblem[] {
  const problems: HealthProblem[] = []
  const { blocking, dnssec, clock, discovery, last_failure: lastFailure } = health

  if (blocking && !blocking.ok) {
    // Right after a start, every list is in `empty` with no pass yet, and the count says it all.
    const lists = blocking.empty ?? []
    const passed = lists.some((list) => list.state !== undefined)
    problems.push({
      key: "overview.health.blocklists",
      level: "failing",
      values: { failing: blocking.sources - blocking.serving, total: blocking.sources },
      href: "/blocklists/",
      ...(passed ? { lists } : {}),
    })
  }
  // The switch is in the top bar of the same page, so it gets no link. The
  // setting of blocking.toml links to its field.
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
    // Somebody turned the zone off on purpose, so it is no problem. The list of the zones says "Off".
    if (zone.state === "off") continue
    // A secondary zone with no copy answers no name, so it fails, and "takes no update" does not say it.
    if (zone.state === "unloaded" || zone.state === "expired") {
      problems.push({
        key: `overview.health.zoneCopy.${zone.state}`,
        level: "failing",
        values: { zone: zone.zone },
        zone: zone.zone,
        help: { key: "overview.health.help.zoneCopy", values: {} },
      })
      continue
    }
    // A secondary zone whose signed copy loaded with no check answers as before, so "takes no update"
    // does not say it, and nothing fails.
    if (zone.state === "zonemd_off") {
      problems.push({
        key: "overview.health.zoneUnchecked",
        level: "degraded",
        values: { zone: zone.zone },
        zone: zone.zone,
        help: { key: "overview.health.help.zoneUnchecked", values: {} },
      })
      continue
    }
    // The zone answers as before, but after the end of a signature a resolver that checks it refuses the
    // answer. So the end fails, as an expired certificate does, and the time before it needs a look.
    if (zone.state === "signatures_end_soon" || zone.state === "signatures_ended") {
      problems.push({
        key: `overview.health.zoneSignatures.${zone.state}`,
        level: zone.state === "signatures_ended" ? "failing" : "degraded",
        values: { zone: zone.zone },
        zone: zone.zone,
        help: { key: `overview.health.help.zoneSignatures.${zone.state}`, values: {} },
      })
      continue
    }
    if (isSigning(zone.state)) {
      problems.push({
        key: `overview.health.zoneSigning.${zone.state}`,
        level: SIGNING_STATES[zone.state],
        values: { zone: zone.zone },
        zone: zone.zone,
        detail: zone.reason,
        help: { key: `overview.health.help.${signingHelp(zone)}`, values: {} },
      })
      continue
    }
    // Nothing says what a state of a newer server does, so its line says only that somebody has to look.
    if (!ZONE_STATES.has(zone.state)) {
      problems.push({
        key: "overview.health.zoneOther",
        level: "degraded",
        values: { zone: zone.zone, reason: zone.reason },
        zone: zone.zone,
      })
      continue
    }
    const stop = zone.witness_stop
    const steps = stop !== undefined && Object.hasOwn(WITNESS_STEPS, stop) ? WITNESS_STEPS[stop] : null
    problems.push({
      key: "overview.health.zone",
      level: "degraded",
      values: { zone: zone.zone, reason: zone.reason },
      zone: zone.zone,
      help: { key: `overview.health.help.${steps ? `witness.${stop}` : `zone.${zone.state}`}`, values: {} },
      ...(steps
        ? { steps: steps.map((step) => ({ key: `overview.health.help.witnessSteps.${step}`, values: {} })) }
        : {}),
    })
  }
  for (const held of heldNames(health.withheld_names ?? [], zones)) problems.push(heldProblem(held))
  if (health.signing_clock) problems.push(signingClockProblem(health.signing_clock))
  // The walk of the resolver has not read the copy of the local root for more
  // than 15 minutes, for a fault, so it asks the root servers. The words of the
  // server say why.
  const notInUse = health.local_root?.not_in_use
  if (notInUse) {
    problems.push({ key: "overview.health.localRoot", level: "degraded", values: {}, detail: notInUse.words })
  }
  for (const secret of health.secrets ?? []) problems.push(secretProblem(secret))
  if (health.tsig_keys) problems.push(tsigKeysProblem(health.tsig_keys.reason))
  if (health.transfer_identity) problems.push(transferIdentityProblem(health.transfer_identity))
  for (const device of health.listener_devices ?? []) problems.push(deviceProblem(device))
  problems.push(...exposureProblems(health.exposure ?? []))
  // Somebody has the right password of these accounts. The server names them to an administrator alone.
  for (const { account, wrong_codes: codes } of health.guessed_codes ?? []) {
    problems.push({
      key: "overview.health.guessedCodes",
      level: "degraded",
      values: { account, count: codes },
      href: "/settings/accounts/",
    })
  }
  // The count is over all accounts. An account that sees its own tokens alone can find none of them.
  if (health.tokens_ending_soon) {
    problems.push({
      key: "overview.health.tokens",
      level: "degraded",
      values: { count: health.tokens_ending_soon },
      href: "/settings/accounts/",
      tab: "tokens",
      elsewhere: { href: "/account/", help: { key: "overview.health.help.tokensOwn", values: {} } },
    })
  }
  if (health.telemetry) problems.push(...telemetryProblems(health.telemetry))
  // A later change that works clears a refusal, so only a refusal above the
  // running revision is a problem.
  if (lastFailure && lastFailure.revision > health.revision) {
    problems.push({
      key: "overview.health.refused",
      level: "degraded",
      values: {},
      href: "/settings/audit/",
      tab: "revisions",
    })
  }
  return problems
}

// A health answer with the time of its read, in epoch milliseconds. The
// overview keeps it, and builds the problems at each render.
// `info` is the answer of GET /api/info, absent or null where it failed: a
// server that waits for a restart gives one more problem. `zones` is the list of the zones, which the
// overview reads only while a name gives no answer.
export type HealthRead = { health: Health; readAt: number; info?: Info | null; zones?: readonly ZoneRow[] | null }

// The problems of the status icon at a render. `clock` is the time of the
// browser at the render. The later of the clock and the read is the time of
// the problems, because the clock does not tick while no timed off runs.
// `current` is the Switch of the provider, or null before its first read.
// So a change of the switch in the top bar shows at once.
// With no Switch, the end of a timed off in `blocking_disabled` counts from
// the time of the read, so the problem goes at its end.
export function lineProblems(read: HealthRead, clock: number, current: Switch | null): HealthProblem[] {
  const now = Math.max(clock, read.readAt)
  const problems = healthProblems(read.health, now, knownSwitch(read, current), read.zones)
  const restart = restartProblem(withoutTelemetry(read.info, problems))
  return restart ? [...problems, restart] : problems
}

// The settings of the place of the query log. Where a problem of the query log already says that
// its place waits for a restart, the count of the saved settings that wait leaves them out, so
// one change does not show as two problems.
const TELEMETRY_SETTINGS = new Set(["telemetry_storage", "telemetry_memory_mib"])

function withoutTelemetry(info: Info | null | undefined, problems: readonly HealthProblem[]): Info | null | undefined {
  const waiting = info?.waits_for_restart
  if (!info || !waiting) return info
  if (!problems.some((problem) => problem.key.startsWith("overview.health.telemetry.restart."))) return info
  return { ...info, waits_for_restart: waiting.filter((key) => !TELEMETRY_SETTINGS.has(key)) }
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
// it helps. Each problem has one, by its key, with its values,
// or the `help` of the problem where it has its own. An account that opens
// another page than the link names gets the help of that page.
export function problemHelp(problem: HealthProblem, session: Session | null): Phrase {
  if (problem.elsewhere && problemLink(problem, session) === problem.elsewhere.href) return problem.elsewhere.help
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

// A name that gives no answer because of its signing. It opens the zone that has the name, or else the
// Zones page, which has the command for an administrator.
function heldProblem({ name, why, step, zone }: HeldName): HealthProblem {
  return {
    key: "overview.health.held",
    level: "failing",
    values: { name },
    why,
    help: { key: `overview.health.help.held.${step}`, values: {} },
    ...(zone === undefined ? { href: "/zones/" } : { zone }),
  }
}

type SigningClock = NonNullable<Health["signing_clock"]>
const SIGNING_CLOCK_STATES = new Set<string>(["no-time-witness"] satisfies SigningClock["state"][])

// The waits of the signing stand still until a person says that the clock is right. The zones answer
// as before, so it is degraded. The words of the server give the command.
function signingClockProblem({ state, way_out: wayOut }: SigningClock): HealthProblem {
  const word = SIGNING_CLOCK_STATES.has(state) ? state : "other"
  return {
    key: `overview.health.signingClock.${word}`,
    level: "degraded",
    values: {},
    detail: wayOut,
    help: { key: `overview.health.help.signingClock.${word}`, values: {} },
  }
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

// A secret that does not read. The server still runs, so it is degraded. The
// texts name the directory of its file, so nobody looks in the wrong one. The
// link opens its row on the This node page, where an admin writes it again. A
// secret with no row there, such as oidc_client_secret, opens the page Secrets,
// which says how to change it. The server sends the name and the reason, never
// the value.
function secretProblem(secret: Secret): HealthProblem {
  const known = Object.hasOwn(SECRET_HELP, secret.reason)
  const shared = Object.hasOwn(SHARED_SECRETS, secret.name)
  const group = known ? SECRET_HELP[secret.reason] : "other"
  const word = known ? secret.reason : "other"
  const directory = shared ? "secrets/shared/" : "secrets/node/"
  return {
    key: `overview.health.secret.${word}${shared && word === "bad_character" ? "_shared" : ""}`,
    level: "degraded",
    values: { name: secret.name, directory, ...(known ? {} : { reason: secret.reason }) },
    help: {
      key: `overview.health.help.secret.${group}${shared && group === "value" ? "_shared" : ""}`,
      values: { directory },
    },
    // A password has its row on This node. The list of the secrets says how to change the other ones.
    ...(SECRETS.some(({ name }) => name === secret.name)
      ? { href: "/settings/node/", setting: secret.name }
      : { href: SECRETS_PATH }),
  }
}

// The key file of the shared keys does not read, so the server holds no key, and every signed
// transfer, NOTIFY and update fails. The other answers still work, so the problem is degraded.
function tsigKeysProblem(reason: string): HealthProblem {
  const known = Object.hasOwn(TSIG_KEYS_HELP, reason)
  const group = known ? TSIG_KEYS_HELP[reason as TsigKeysReason] : "other"
  return {
    key: `overview.health.tsigKeys.${known ? reason : "other"}`,
    level: "degraded",
    values: known ? {} : { reason },
    help: { key: `overview.health.help.tsigKeys.${group}`, values: {} },
    href: "/settings/keys/",
  }
}

type TransferIdentity = NonNullable<Health["transfer_identity"]>

// The states of the client identity of transfers that the console has words for. A state of a newer
// server gets `other`.
const TRANSFER_IDENTITY_STATES = new Set<string>(["unreadable", "unopened"] satisfies TransferIdentity["state"][])

// The client identity of zone transfers does not read, or its store did not open. Each try of a
// zone that shows the client certificate then fails, and every other answer still works, so the
// problem is degraded. The server gives the reason to an admin alone, with paths under the state
// root, and it shows as it comes. The link opens the row of the identity on This node, where an
// admin replaces it.
function transferIdentityProblem(identity: TransferIdentity): HealthProblem {
  const known = TRANSFER_IDENTITY_STATES.has(identity.state)
  return {
    key: `overview.health.transferIdentity.${known ? identity.state : "other"}`,
    level: "degraded",
    values: known ? {} : { state: identity.state },
    ...(identity.reason ? { detail: identity.reason } : {}),
    href: "/settings/node/",
    setting: "transfer_identity",
  }
}

// The link of a problem for the user: a page that the account cannot open, such as
// Shared keys for a viewer, gets no link.
export function problemLink(problem: HealthProblem, session: Session | null): HealthPage | undefined {
  if (problem.href === undefined || session === null) return problem.href
  return canOpen(session, problem.href) ? problem.href : problem.elsewhere?.href
}

// The setting that each problem of the query log opens: the first of the section "Query log
// store" of This node, on the tab Disk and API.
const TELEMETRY_LINK = { href: "/settings/node/", setting: "telemetry_storage" } as const

// The problems of the query log: off, full, a room that could not be measured, the flow of the log,
// a store in memory that started empty, an old copy, and a place that waits for a restart. The
// server runs and DNS answers in each, so each is degraded. The words of the server come as they
// are, in `detail`.
function telemetryProblems(telemetry: Telemetry): HealthProblem[] {
  const problems: HealthProblem[] = []
  const { off, full, unmeasured, emptied, old_copy: oldCopy } = telemetry
  if (off) {
    const known = Object.hasOwn(OFF_HELP, off.reason)
    const group = known ? OFF_HELP[off.reason] : "other"
    // The figures of unfit name the days that fit and the room that the days need.
    const help: Phrase =
      group === "unfit" && off.unfit
        ? {
            key: "overview.health.help.telemetry.off.unfitDays",
            values: { days: off.unfit.days, fit: off.unfit.days_that_fit, mib: off.unfit.room_needed_mib },
          }
        : { key: `overview.health.help.telemetry.off.${group}`, values: {} }
    problems.push({
      key: `overview.health.telemetry.off.${known ? off.reason : "other"}`,
      level: "degraded",
      values: known ? {} : { reason: off.reason },
      detail: off.problem,
      help,
      ...TELEMETRY_LINK,
    })
  }
  if (full) {
    const problem = wordProblem("full", full.reason, FULL_REASONS, "reason", full.problem)
    problems.push(full.reason === "log_room" ? { ...problem, ...roomLink(telemetry) } : problem)
  }
  if (unmeasured) {
    problems.push({
      key: "overview.health.telemetry.unmeasured",
      level: "degraded",
      values: { call: unmeasured.call },
      detail: unmeasured.problem,
      ...TELEMETRY_LINK,
    })
  }
  problems.push(...flowProblems(telemetry))
  if (emptied) problems.push(wordProblem("emptied", emptied.reason, EMPTIED_REASONS, "reason", emptied.problem))
  if (oldCopy) {
    // A copy that a change left gives its directory. A copy that cannot be known or read gives
    // why, and else its directory.
    const detail = oldCopy.state === "left" ? oldCopy.directory : (oldCopy.problem ?? oldCopy.directory)
    problems.push(wordProblem("oldCopy", oldCopy.state, OLD_COPY_STATES, "state", detail))
  }
  const place = placeProblem(telemetry)
  if (place) problems.push(place)
  return problems
}

// The setting that gives a log with no room more room: "Room for the query log" on the DNS page
// for a log on the disk, and "Memory for the query log" on This node for a log in memory. The
// place that runs comes first. Before it is ready, the place that node.toml asks for stands in.
function roomLink({ requested, effective }: Telemetry): Pick<HealthProblem, "href" | "setting"> {
  return (effective?.storage ?? requested.storage) === "memory"
    ? { href: "/settings/node/", setting: "telemetry_memory_mib" }
    : { href: "/settings/dns/", setting: "retention_mib" }
}

// A month of the hourly counts, as `YYYY-MM`. Another text, from a newer server, never reaches the
// line.
const MONTH = /^\d{4}-\d{2}$/

// The problems of the flow of the log, in the order of the line of `tadoru health`: its writes
// stopped, damage in its files, a write of the hourly counts that waits, counts that stopped,
// counts in memory that lost their oldest months, and a clear that waits, stopped or starts again
// and again. Each is degraded, as DNS answers. The words of the server come in `detail`. Only the
// counts in memory link, to the room that gives them back. A restart or the disk fixes the others.
// The lag of the queue and the writes that are behind are left out, as `tadoru health` leaves
// them out. The lag comes and goes within seconds. Writes behind by more than two flushes are a
// slow disk, and the server log warns of them. A failure that a new try does not fix shows as
// writes_stopped or full.
function flowProblems(telemetry: Telemetry): HealthProblem[] {
  const problems: HealthProblem[] = []
  const said = (key: string, problem: { problem: string } | undefined) => {
    if (problem) problems.push(flowProblem(key, {}, problem.problem))
  }
  said("writesStopped", telemetry.writes_stopped)
  const damaged = telemetry.damaged ?? []
  // The server fills the list before it counts more, so a damage past the list comes with a list.
  if (damaged.length > 0) {
    const files = [...new Set(damaged.map((damage) => damage.path))]
    problems.push({
      ...flowProblem("damaged", { count: files.length }, files.join(", ")),
      ...(telemetry.damaged_more ? { help: { key: "overview.health.help.telemetry.damagedMore", values: {} } } : {}),
    })
  }
  said("countsWait", telemetry.rollups_waits)
  said("countsStopped", telemetry.rollups_stopped)
  const month = telemetry.rollups_from
  if (month !== undefined && MONTH.test(month)) {
    problems.push({
      ...flowProblem("countsFrom", { month }),
      href: "/settings/node/",
      setting: "telemetry_memory_mib",
    })
  }
  said("clearWaits", telemetry.redaction_waits)
  said("clearStopped", telemetry.redaction_stopped)
  if (telemetry.redaction_restarts !== undefined) {
    problems.push(flowProblem("clearRestarts", { count: telemetry.redaction_restarts }))
  }
  return problems
}

// One problem of the flow: its line and its help have the same values.
function flowProblem(part: string, values: Record<string, string | number>, detail?: string): HealthProblem {
  return {
    key: `overview.health.telemetry.${part}`,
    level: "degraded",
    values,
    ...(detail ? { detail } : {}),
    help: { key: `overview.health.help.telemetry.${part}`, values },
  }
}

// A state of the query log with a word of the server: the key and the help name the word, and a
// word that the console does not know gives `other` with the word.
function wordProblem(
  part: "full" | "emptied" | "oldCopy",
  word: string,
  known: ReadonlySet<string>,
  name: "reason" | "state",
  detail: string | undefined,
): HealthProblem {
  const state = known.has(word) ? word : "other"
  return {
    key: `overview.health.telemetry.${part}.${state}`,
    level: "degraded",
    values: state === "other" ? { [name]: word } : {},
    ...(detail ? { detail } : {}),
    help: { key: `overview.health.help.telemetry.${part}.${state}`, values: {} },
    ...TELEMETRY_LINK,
  }
}

// A place of node.toml that is not the place where the store runs waits for a restart: another
// storage, or another room of a store in memory. While the store opens, or where it never got
// ready, there is no place that runs, and `off` says why.
function placeProblem({ requested, effective }: Telemetry): HealthProblem | null {
  if (!effective) return null
  const help = { key: "overview.health.help.telemetry.restart", values: {} }
  if (requested.storage !== effective.storage) {
    const known = STORAGES.has(requested.storage)
    return {
      key: `overview.health.telemetry.restart.${known ? requested.storage : "other"}`,
      level: "degraded",
      values: known ? {} : { storage: requested.storage },
      help,
      ...TELEMETRY_LINK,
    }
  }
  if (requested.storage !== "memory" || effective.memory_mib === undefined) return null
  if (requested.memory_mib === effective.memory_mib) return null
  return {
    key: "overview.health.telemetry.restart.room",
    level: "degraded",
    values: { mib: requested.memory_mib, now: effective.memory_mib },
    help,
    href: "/settings/node/",
    setting: "telemetry_memory_mib",
  }
}

// A listener with a device whose sockets do not all hold the device of the name of its entry. The
// line names the worst state of its sockets, with the sockets in that state and all the sockets
// of the listener. Where a restart binds another entry, the help names it in place of the help of
// the state. The link opens the list of the listener on This node.
function deviceProblem(device: ListenerDevice): HealthProblem {
  const worst = DEVICE_STATES.find((state) => device.states.some((each) => each.state === state))
  const word = worst ?? device.states[0]?.state ?? "other"
  const named = device.states.filter((each) => each.state === word)
  // Not `count`, which i18next takes for the form of a plural.
  const sockets = named.reduce((sum, each) => sum + each.sockets.udp + each.sockets.tcp, 0)
  const values: Record<string, string | number> = {
    listener: device.listener,
    setting: device.setting,
    sockets,
    total: device.sockets.udp + device.sockets.tcp,
  }
  // A renamed device gives its new name. A newer server could leave it out, and then the line
  // names the state as for a word that the console does not know.
  const name = named.find((each) => each.name !== undefined)?.name
  let state: string = worst ?? "other"
  if (state === "renamed" && name === undefined) state = "other"
  if (state === "renamed" && name !== undefined) values.name = name
  if (state === "other") values.state = word
  const help: Phrase = device.restart
    ? { key: "overview.health.help.device.restart", values: { entry: device.restart } }
    : { key: `overview.health.help.device.${state}`, values: {} }
  return {
    key: `overview.health.device.${state}`,
    level: DEVICE_FAILS.has(state) ? "failing" : "degraded",
    values,
    help,
    href: "/settings/node/",
    ...(LISTEN_SETTINGS.has(device.setting) ? { setting: device.setting } : {}),
  }
}

// The lists that let in every public address, one problem for each setting. The server gives an entry
// for each family and each address, and one row names them all. A private range is no problem here:
// the default list holds them, so the icon would warn for ever on each server with a public address.
function exposureProblems(exposure: readonly Exposure[]): HealthProblem[] {
  const open = exposure.filter((entry) => entry.reason === "every_public_address")
  return [...new Set(open.map((entry) => entry.setting))].map((setting) => {
    const entries = open.filter((entry) => entry.setting === setting)
    const listed = (values: (string | undefined)[]) =>
      [...new Set(values.filter((value) => value !== undefined))].join(", ")
    const known = EXPOSURE_SETTINGS.has(setting)
    const values: Record<string, string> = { ranges: listed(entries.map((entry) => entry.range)) }
    const addresses = listed(entries.map((entry) => entry.address))
    if (setting === "allow_recursion") values.addresses = addresses
    if (!known) values.setting = setting
    return {
      key: `overview.health.exposure.${known ? setting : "other"}`,
      level: "degraded",
      values,
      href: "/settings/node/",
      ...(known ? { setting } : {}),
    }
  })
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

// The problems of the box over the cards: the parts that fail first, and at most LISTED of them. The
// popup of the icon has them all.
export const LISTED = 4

export function listedProblems(problems: readonly HealthProblem[]): { shown: HealthProblem[]; more: number } {
  const ordered = [
    ...problems.filter((problem) => problem.level === "failing"),
    ...problems.filter((problem) => problem.level !== "failing"),
  ]
  return { shown: ordered.slice(0, LISTED), more: Math.max(0, ordered.length - LISTED) }
}
