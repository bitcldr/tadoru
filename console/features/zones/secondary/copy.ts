// The panel of a secondary zone on the page of the zone: its primaries, where its copy stands,
// the copy with its serial and its deadline, the timers of the copy, and the tries of the refresh
// task. The component calls `t`, so this file gives keys of common.json and no English, except
// the words of the server, the addresses and the numbers. The server gives times in seconds since
// the Unix epoch.
import type { SecondaryRow, ZonemdPolicy } from "../../../lib/api/zones.ts"
import { formatDateTime } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { stateOf, type Timer, timerSpan } from "../stub/stub.ts"
import type { StateWord } from "../view.ts"

// What the panel shows.
// - `primaries`: each primary as the server writes it, such as `10.0.0.53:53` or
//   `tls://ns1.corp.example (10.0.0.53)`.
// - `state`: where the copy stands, or null for a zone that is off, which the task does not
//   follow.
// - `copy`: the copy that the zone holds, or null before the first copy. `from`, `transferred`,
//   `checked` and `expires` are null where the server gives none. A copy that stopped, as one
//   that expired, has no `expires`, and the state and the header say why. A zone that is off
//   has no `expires` either: the refresh task does not follow it, so no check moves the
//   deadline. The deadline goes on, and a copy past it expires when the zone turns on. The read
//   of a zone that is off gives no `state`.
// - `timers`: refresh, retry and expire of the copy, or null with no copy.
// - `nextCheck`: when the timers start the next try, and whether that time passed, so that the
//   try waits for a free place. Null while a try runs and where the task does not follow the zone.
// - `lastTry`, `running` and `refreshFrom`: as for a learned stub. They show only where the
//   refresh task follows the zone, because the server gives `running` only then.
// - `zonemd`: the last ZONEMD check of a copy, and the setting in force. It shows where the
//   refresh task follows the zone, as the tries do, or where the read gives a check.
export type SecondaryPanel = {
  primaries: string[]
  state: StateWord | null
  copy: {
    serial: number
    from: string | null
    transferred: string | null
    checked: string | null
    expires: string | null
  } | null
  timers: Timer[] | null
  nextCheck: { at: string; passed: boolean } | null
  lastTry: { at: string; outcome: StateWord; detail: string } | "notYet" | null
  running: boolean
  refreshFrom: string | null
  zonemd: ZonemdLine | null
}

// The row of the last ZONEMD check (RFC 8976) of a copy.
// - `check`: what the check decided, with the reason of a refusal, or "Off" where the setting in
//   force checks nothing, or "No check yet" before the first check of this run of the server.
// - `of`: the serial of the copy that it checked and the time of the check, or null with no check.
// - `detail`: the words of the server, or null with no check.
// - `todo`: what a person can do after a refusal of the DNSSEC check, or null for every other check.
// - `setting`: where the setting in force comes from, as the key of its line, and its word:
//   zone.toml, or the DNS settings, whose word is null while their read runs or failed.
export type ZonemdLine = {
  check: StateWord
  of: { serial: number; at: string } | null
  detail: string | null
  todo: Phrase | null
  setting: { key: string; policy: Phrase | null }
}

// A copy that serves is green, a copy that waits for a check or a retry is ochre, and an expired
// copy, which answers SERVFAIL, is crimson. `idle` is a choice of the resolver, so it is gray.
const STATES: Readonly<Record<string, StateWord["color"]>> = {
  unloaded: "ochre",
  fresh: "pine",
  due: "ochre",
  retrying: "ochre",
  expired: "crimson",
  pending: "ochre",
  idle: null,
}

// A new copy and a copy that is still current both worked.
const TRY_OUTCOMES: Readonly<Record<string, StateWord["color"]>> = {
  loaded: "pine",
  current: "pine",
  failed: "crimson",
}

const ZONEMD_OUTCOMES: Readonly<Record<string, StateWord["color"]>> = {
  verified: "pine",
  absent: null,
  unsupported: "ochre",
}

type ZonemdReason = NonNullable<NonNullable<SecondaryRow["verification"]>["reason"]>

// Each reason of a refusal, and the check that gives it: the check of the ZONEMD record and its
// digest, or the DNSSEC check of the copy against the keys that its parent zone names. The cause
// and the way out of a DNSSEC refusal are often not in the zone itself, so it says what to do. A
// reason that a newer server sends shows as it comes.
const ZONEMD_REASONS: Readonly<Record<ZonemdReason, "record" | "dnssec">> = {
  absent: "record",
  unsupported: "record",
  digest: "record",
  serial: "record",
  length: "record",
  twice: "record",
  malformed: "record",
  soa: "record",
  keys: "dnssec",
  signature: "dnssec",
  missing: "dnssec",
  unproved: "dnssec",
  clock: "dnssec",
  budget: "dnssec",
  "parent-unknown": "dnssec",
}

const isReason = (reason: string): reason is ZonemdReason => Object.hasOwn(ZONEMD_REASONS, reason)

const POLICIES = new Set(["off", "verify", "require"])

function policyWord(policy: string): Phrase {
  return POLICIES.has(policy)
    ? { key: `zones.secondary.zonemd.policy.${policy}`, values: {} }
    : { key: "zones.secondary.zonemd.policy.other", values: { policy } }
}

// `inDns` is the `zonemd` of [zones] in the DNS settings, the value of a zone whose zone.toml
// names none, or null while that read runs or failed.
export function zonemdLine(row: SecondaryRow, inDns: ZonemdPolicy | null): ZonemdLine {
  // The read gives no `zonemd` where it could not read zone.toml, so the setting is not known.
  const own = row.zonemd
  const inForce = own === undefined ? null : (own ?? inDns)
  const setting =
    own === undefined
      ? { key: "zones.secondary.zonemd.unread", policy: null }
      : own !== null
        ? { key: "zones.secondary.zonemd.inFile", policy: policyWord(own) }
        : inDns !== null
          ? { key: "zones.secondary.zonemd.inDns", policy: policyWord(inDns) }
          : { key: "zones.secondary.zonemd.fromDns", policy: null }
  const check = row.verification
  if (check === undefined) {
    const key = inForce === "off" ? "zones.secondary.zonemd.off" : "zones.secondary.zonemd.notYet"
    return { check: { word: { key, values: {} }, color: null }, of: null, detail: null, todo: null, setting }
  }
  const of = { serial: check.serial, at: formatDateTime(check.at * SECOND_MS) }
  if (check.outcome === "refused") {
    // Each reason words the whole refusal, such as "Refused: the digest does not match".
    const reason = check.reason ?? ""
    const known = isReason(reason)
    const word: Phrase = known
      ? { key: `zones.secondary.zonemd.refused.${reason}`, values: {} }
      : { key: "zones.secondary.zonemd.refused.other", values: { reason } }
    const todo: Phrase | null =
      known && ZONEMD_REASONS[reason] === "dnssec" ? { key: `zones.secondary.zonemd.todo.${reason}`, values: {} } : null
    return { check: { word, color: "crimson" }, of, detail: check.detail, todo, setting }
  }
  return {
    check: stateOf("zones.secondary.zonemd.outcome", ZONEMD_OUTCOMES, check.outcome),
    of,
    detail: check.detail,
    todo: null,
    setting,
  }
}

// `at` is the time of the read in milliseconds. `zonemdInDns` is the `zonemd` of [zones] in
// the DNS settings, or null while that read runs or failed.
export function secondaryPanel(
  row: SecondaryRow,
  lang = "en",
  at = 0,
  zonemdInDns: ZonemdPolicy | null = null,
): SecondaryPanel {
  const { copy, timers, last_try: last, next_check_at: check, next_refresh_at: next } = row
  const time = (seconds: number | undefined) => (seconds === undefined ? null : formatDateTime(seconds * SECOND_MS))
  const tries = row.running !== undefined
  return {
    primaries: row.primaries,
    state: row.state === undefined ? null : stateOf("zones.secondary.stateOf", STATES, row.state),
    copy:
      copy === undefined
        ? null
        : {
            serial: copy.serial,
            from: copy.from ?? null,
            transferred: time(copy.transferred),
            checked: time(copy.checked),
            expires: row.state === undefined ? null : time(copy.expires),
          },
    timers:
      timers === undefined
        ? null
        : [
            { label: "zones.stub.refresh", span: timerSpan(timers.refresh, lang) },
            { label: "zones.stub.retry", span: timerSpan(timers.retry, lang) },
            { label: "zones.stub.expire", span: timerSpan(timers.expire, lang) },
          ],
    nextCheck: check === undefined ? null : { at: formatDateTime(check * SECOND_MS), passed: check * SECOND_MS <= at },
    lastTry: !tries
      ? null
      : last === undefined
        ? "notYet"
        : {
            at: formatDateTime(last.at * SECOND_MS),
            outcome: stateOf("zones.secondary.tryOf", TRY_OUTCOMES, last.outcome),
            detail: last.detail,
          },
    running: row.running === true,
    refreshFrom: tries && next !== undefined && next * SECOND_MS > at ? formatDateTime(next * SECOND_MS) : null,
    zonemd: tries || row.verification !== undefined ? zonemdLine(row, zonemdInDns) : null,
  }
}
